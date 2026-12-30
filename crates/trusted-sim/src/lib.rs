//! Headless trusted-terminal simulator (host only).
//!
//! One process, two surfaces, and a [`Card`] (`trusted-card`) behind them:
//! - TCP card surface (default port 7432): VPCD-shaped 2-byte big-endian
//!   length framing, byte 0x01 = transmit APDU, 0x02 = reset. The APDUs go
//!   to the same dispatcher a firmware uses. Approval is NOT host-callable:
//!   there is no APPROVE APDU.
//! - JSON console (stdin/stdout): the local actions (approve, reject, cancel,
//!   turning the pages of a review), screenshots and status. It stands in for
//!   the device's touch panel.
//!
//! Screenshots are drawn by `trusted-display`, as the device's panel is
//! drawn, and written as PNG.
//!
//! The simulator makes its key as the firmware does ([`Sim::with_generator`]):
//! from a generator through the checked read of `trusted_core::rng`, with
//! the record of what the generator did as the first line of its audit
//! log. Its generator is the operating system's; `--rng` can put a faulty
//! one in its place, to see the device refuse to make a key from it.
//!
//! Its clock is the host's wall clock, which the console can move forward
//! (`advance-time`) and nothing can move back: a test or a story lets the
//! device's bounds pass, the idle bound of a login and a session's own,
//! without waiting for them to. The firmware has no such command: its clock
//! runs on its own timer.

#![forbid(unsafe_code)]

extern crate alloc;

use std::io::{BufRead, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use trusted_backend::{MultiBackend, SoftwareBackend};
use trusted_ca::{
    assemble_certificate, bitstring_der, build_name, cert_pem, der_seq, ext_der, serial_bytes_from,
    tbs_der, tlv, validity_der, CaIdentity, OID_O,
};
use trusted_card::standard_terminal;
use trusted_card::Card;
pub use trusted_card::{apdu, PROFILE_AID};
use trusted_core::app::SerialSource;
use trusted_core::audit::{AuditEvent, AuditSink};
use trusted_core::backend::SignBackend;
use trusted_core::clock::TrustedClock;
use trusted_core::rng::{Checked, Fault, Refusal, WordSource};
use trusted_core::Terminal;
use trusted_nostr::{software::NostrSoftwareBackend, NostrPolicy};
use trusted_ui::Screen;

pub const CARD_PORT_DEFAULT: u16 = 7432;
pub const SIM_PIN: &str = "123456";
// ------------------------------------------------------------- clock/rng
/// The host's wall clock, in milliseconds.
fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The simulator's clock: the host's wall clock, moved forward by what the
/// console's `advance-time` asked for, and never back. It is one clock for
/// the card and for the certificate the simulator dates at start-up.
#[derive(Clone, Default)]
pub struct SimClock {
    ahead_ms: Arc<AtomicU64>,
}

impl SimClock {
    /// Let `ms` pass. They add to whatever was let pass before.
    pub fn advance(&self, ms: u64) {
        self.ahead_ms.fetch_add(ms, Ordering::Relaxed);
    }
}

impl TrustedClock for SimClock {
    fn now_ms(&self) -> u64 {
        wall_ms().saturating_add(self.ahead_ms.load(Ordering::Relaxed))
    }
    fn source(&self) -> &'static str {
        "host-sim-wall"
    }
}

/// The operating system's generator, as a [`WordSource`]: four bytes of
/// `getrandom` to a word. It has no flags to report, and nothing to reset;
/// a call the system refuses is a fault of the source, and is counted.
struct OsRandom;

impl WordSource for OsRandom {
    fn next_word(&mut self) -> Result<u32, Fault> {
        let mut word = [0u8; 4];
        getrandom::fill(&mut word).map_err(|_| Fault::Seed)?;
        Ok(u32::from_ne_bytes(word))
    }
    fn recover(&mut self) {}
    fn source(&self) -> &'static str {
        "host-os"
    }
}

/// A generator that fails the checks, each in one of the two ways there
/// are. For a test of the refusals, and for the story that shows them:
/// never a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum FaultyGenerator {
    /// The same word every time: the continuous test refuses the second.
    Repeating,
    /// A fault on every word: past the bound of resets, refused.
    Faulting,
}

impl WordSource for FaultyGenerator {
    fn next_word(&mut self) -> Result<u32, Fault> {
        match self {
            FaultyGenerator::Repeating => Ok(0x5A5A_5A5A),
            FaultyGenerator::Faulting => Err(Fault::Seed),
        }
    }
    fn recover(&mut self) {}
    fn source(&self) -> &'static str {
        "test-faulty-generator"
    }
}

/// Serial numbers from the generator the key was made from: the same
/// checked read, the same count of resets, the same refusal kept.
struct Serial(Checked<Box<dyn WordSource + Send>>);

impl SerialSource for Serial {
    fn random_64bit(&mut self) -> Result<u64, Refusal> {
        let high = u64::from(self.0.word()?.value);
        let low = u64::from(self.0.word()?.value);
        Ok((high << 32) | low)
    }
}

// ------------------------------------------------------------- audit sink
struct FileAudit {
    path: String,
}

impl AuditSink for FileAudit {
    fn record(&mut self, ev: &AuditEvent) {
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let mut line = ev.to_json_line();
            line.push('\n');
            let _ = f.write_all(line.as_bytes());
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::new();
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

// ------------------------------------------------------------------ sim
/// A simulator: the [`Card`] behind the two surfaces, with the fixtures it
/// wrote at start-up. The card's fields are reached through `Deref`, as in
/// `sim.terminal`.
pub struct Sim {
    pub card: Card,
    ca_pem: String,
    nostr_pubkey: [u8; 32],
    clock: SimClock,
}

impl std::ops::Deref for Sim {
    type Target = Card;

    fn deref(&self) -> &Card {
        &self.card
    }
}

impl std::ops::DerefMut for Sim {
    fn deref_mut(&mut self) -> &mut Card {
        &mut self.card
    }
}

impl Sim {
    pub fn new(fixtures: &str, audit_path: &str) -> Result<Self, String> {
        Self::new_with_nostr_policy(fixtures, audit_path, NostrPolicy::default())
    }

    pub fn new_with_nostr_policy(
        fixtures: &str,
        audit_path: &str,
        nostr_policy: NostrPolicy,
    ) -> Result<Self, String> {
        Self::new_with_options(fixtures, audit_path, nostr_policy, false)
    }

    pub fn new_with_options(
        fixtures: &str,
        audit_path: &str,
        nostr_policy: NostrPolicy,
        auto_approve: bool,
    ) -> Result<Self, String> {
        Self::with_generator(
            fixtures,
            audit_path,
            nostr_policy,
            auto_approve,
            Box::new(OsRandom),
        )
    }

    /// The simulator with its key made from `generator`, through the
    /// checked read, as the firmware makes its own: a generator that
    /// refuses makes no key and no simulator, and the error says why.
    pub fn with_generator(
        fixtures: &str,
        audit_path: &str,
        nostr_policy: NostrPolicy,
        auto_approve: bool,
        generator: Box<dyn WordSource + Send>,
    ) -> Result<Self, String> {
        // A log is one device's, from its first record. This run makes a
        // new device, whose first record says zero before it: appended to
        // a log that already holds records, the file would be two chains
        // and verify only as two. So the file must be new, or empty.
        if std::fs::metadata(audit_path).is_ok_and(|meta| meta.len() > 0) {
            return Err(format!(
                "the audit log {audit_path} already holds records: a log is one device's, \
                 from its first record. Give this run its own --audit path"
            ));
        }
        std::fs::create_dir_all(fixtures).map_err(|e| e.to_string())?;
        // --- disposable CA bootstrap (software backend, clearly labeled) ---
        // The key from the generator, through the checked read; the
        // generator stays for the serial numbers.
        let mut generator = Checked::new(generator);
        let (mut backend, key_record) =
            SoftwareBackend::from_generator_with_pin(1, "ca-root", &mut generator, SIM_PIN)
                .map_err(|why| match why {
                    trusted_backend::KeyGenError::Generator(refusal) => {
                        format!("the random generator refused: {}", refusal.reason())
                    }
                    trusted_backend::KeyGenError::Backend(_) => {
                        String::from("no key could be made from the generator's words")
                    }
                })?;
        backend
            .verify_pin(1, SIM_PIN.as_bytes())
            .map_err(|_| "pin")?;
        let pk = backend.public_key(1).map_err(|_| "pubkey")?;
        let mut ski = [0u8; 32];
        ski.copy_from_slice(&sha2_digest(&pk.point));
        let identity = CaIdentity {
            name_der: build_name(&[
                (OID_O, "Trusted Terminal Test CA"),
                ("2.5.4.3", "Trusted Terminal Test CA"),
            ]),
            display: "Trusted Terminal Test CA".into(),
            key_id: 1,
            ski,
        };
        // Authoritative root TBS, signed through the backend, assembled here.
        let mut serial = Serial(generator);
        let bc = der_seq(&[&tlv(0x01, &[0xFF])]); // CA:TRUE
        let ku = bitstring_der(1, &[0x06]); // keyCertSign|cRLSign
        let ski_ext = tlv(0x04, &ski);
        let exts = der_seq(&[
            &ext_der("2.5.29.19", true, &bc),
            &ext_der("2.5.29.15", true, &ku),
            &ext_der("2.5.29.14", false, &ski_ext),
        ]);
        let clock = SimClock::default();
        let now = clock.now_ms() / 1000;
        let tbs = tbs_der(
            &serial_bytes_from(
                serial
                    .random_64bit()
                    .map_err(|why| format!("the random generator refused: {}", why.reason()))?,
            ),
            &identity.name_der,
            &validity_der(now - 60, now + 3650 * 86400),
            &identity.name_der,
            &spki_der(&pk.point),
            Some(&exts),
        );
        let digest = sha2_digest(&tbs);
        let sig = backend.sign(1, &digest).map_err(|_| "root sign")?;
        let root = assemble_certificate(&tbs, &sig).map_err(|e| e.to_string())?;
        // The bootstrap used the CA key to sign the root. That authorization
        // must not carry into the first host session: the host has to verify
        // the PIN itself before it can begin a request.
        backend.deauthenticate();
        let ca_pem = cert_pem(&root);
        std::fs::write(alloc::format!("{fixtures}/ca_root.pem"), &ca_pem)
            .map_err(|e| e.to_string())?;
        std::fs::write(alloc::format!("{fixtures}/ca_root.der"), &root)
            .map_err(|e| e.to_string())?;
        std::fs::write(alloc::format!("{fixtures}/ca_pubkey.hex"), hex(&pk.point))
            .map_err(|e| e.to_string())?;

        // --- Nostr key: a software secp256k1 key for the simulator. The
        // optional Satochip backend replaces this in hardware.
        let nostr = NostrSoftwareBackend::from_secret(2, &[0x42u8; 32], SIM_PIN)
            .map_err(|_| "nostr keygen")?;
        let nostr_pubkey = nostr.public_xonly();
        let backend = MultiBackend::new(alloc::vec![Box::new(backend), Box::new(nostr),]);

        // --- the card: the terminal with its four applications, and the
        // display --- the same object the firmware puts behind its
        // transport. The bootstrap used the CA key to sign the root; the
        // card starts with nothing selected and no PIN verified.
        let mut terminal = standard_terminal(
            Box::new(backend),
            CaIdentity {
                name_der: identity.name_der,
                display: identity.display.clone(),
                key_id: 1,
                ski,
            },
            Some((nostr_policy, nostr_pubkey)),
            Box::new(clock.clone()),
            Box::new(serial),
            Box::new(FileAudit {
                path: audit_path.to_string(),
            }),
        );
        // The first record of the device's audit: how its key was made,
        // before anything is asked of the card.
        terminal.record_key_generation(1, key_record);
        let mut card = Card::new(terminal, &identity.display)?;
        card.set_auto_approve(auto_approve);
        Ok(Sim {
            card,
            ca_pem,
            nostr_pubkey,
            clock,
        })
    }
}

impl Sim {
    /// PEM of the disposable CA root generated for this simulator run.
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// The x-only Nostr public key of the simulator's software key.
    pub fn nostr_pubkey(&self) -> &[u8; 32] {
        &self.nostr_pubkey
    }

    /// Let `ms` pass on the simulator's clock, and give the card what it
    /// gets on a tick of the firmware: its clock is checked.
    pub fn advance_time(&mut self, ms: u64) {
        self.clock.advance(ms);
        self.card.check_timeout();
        self.card.check_idle();
    }

    /// What the simulator's clock says, in milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }
}

fn sha2_digest(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).into()
}

/// SPKI DER for an uncompressed P-256 point (EC public key + prime256v1).
fn spki_der(point: &[u8]) -> Vec<u8> {
    let alg = der_seq(&[
        &tlv(0x06, &trusted_ca::encode_oid("1.2.840.10045.2.1")),
        &tlv(0x06, &trusted_ca::encode_oid("1.2.840.10045.3.1.7")),
    ]);
    der_seq(&[&alg, &bitstring_der(0, point)])
}

// ------------------------------------------------------------- console
pub fn console_command(sim: &mut Sim, line: &str) -> String {
    let v: serde_json::Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return json_ev("error", Some("bad json"), None),
    };
    let cmd = v.get("cmd").and_then(|c| c.as_str()).unwrap_or("");
    match cmd {
        "status" => {
            let data = alloc::format!(
                "{{\"screen\":\"{}\",\"session\":\"{}\",\"pin\":{}}}",
                sim.ui.name(),
                fmt_session(&sim.terminal),
                sim.pin_verified
            );
            json_ev("state", None, Some(alloc::format!("\"data\":{data}")))
        }
        // Let time pass, as the firmware's clock does on its own: `ms` is
        // how many milliseconds. The device then gets what it gets on each
        // of the firmware's ticks, so that a session or a login whose bound
        // has passed ends here, without the host asking for anything. Time
        // only moves forward.
        "advance-time" => {
            let Some(ms) = v.get("ms").and_then(serde_json::Value::as_u64) else {
                return json_ev("error", Some("advance-time needs ms, a whole number"), None);
            };
            sim.advance_time(ms);
            json_ev(
                "time",
                None,
                Some(alloc::format!(
                    "\"advanced_ms\":{ms},\"now_ms\":{},\"screen\":\"{}\",\"pin\":{}",
                    sim.now_ms(),
                    sim.ui.name(),
                    sim.pin_verified
                )),
            )
        }
        // The local actions, as the device's touch panel makes them.
        "approve" => match sim.card.approve() {
            Ok(()) => json_ev("approved", None, None),
            Err(e) => json_ev(
                "error",
                Some(&alloc::format!("{}: {}", e.code(), e.detail())),
                None,
            ),
        },
        "reject" => match sim.card.reject() {
            Ok(()) => json_ev("rejected", None, None),
            Err(e) => json_ev(
                "error",
                Some(&alloc::format!("{}: {}", e.code(), e.detail())),
                None,
            ),
        },
        "cancel" => match sim.card.cancel() {
            Ok(()) => json_ev("cancelled", None, None),
            Err(e) => json_ev(
                "error",
                Some(&alloc::format!("{}: {}", e.code(), e.detail())),
                None,
            ),
        },
        // Turning the pages of a review: a local action, as a touch on the
        // page button is. The answer says where the display is now.
        "page-next" => {
            let pages = trusted_display::layout(&sim.ui).len();
            let before = sim.ui.page();
            sim.card.next_page(pages);
            pager(&sim.ui, pages, before)
        }
        "page-prev" => {
            let pages = trusted_display::layout(&sim.ui).len();
            let before = sim.ui.page();
            sim.card.prev_page();
            pager(&sim.ui, pages, before)
        }
        "keys" => {
            let keys = sim
                .terminal
                .backend()
                .discover()
                .map(|keys| {
                    keys.iter()
                        .map(|k| {
                            serde_json::json!({
                                "key_id": k.key_id,
                                "label": k.label,
                                "algorithm": k.algorithm.name(),
                                "origin": if k.origin == trusted_core::backend::KeyOrigin::Generated {
                                    "generated"
                                } else {
                                    "software"
                                },
                                "capabilities": k.capabilities,
                            })
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            json_ev(
                "keys",
                None,
                Some(alloc::format!(
                    "\"keys\":{}",
                    serde_json::to_string(&keys).unwrap_or_else(|_| "[]".into())
                )),
            )
        }
        "ca-pubkey" => {
            let pubkey = sim
                .terminal
                .backend()
                .public_key(1)
                .map(|pk| hex(&pk.point))
                .unwrap_or_default();
            json_ev(
                "ca-pubkey",
                None,
                Some(alloc::format!("\"pubkey\":\"{pubkey}\"")),
            )
        }
        "nostr-pubkey" => {
            let pubkey = hex(&sim.nostr_pubkey);
            json_ev(
                "nostr-pubkey",
                None,
                Some(alloc::format!("\"pubkey\":\"{pubkey}\"")),
            )
        }
        "screenshot" => {
            let path = v
                .get("path")
                .and_then(|p| p.as_str())
                .unwrap_or("screen.png");
            match render_png(&sim.ui, path) {
                Ok(()) => json_ev("screenshot", Some(path), None),
                Err(e) => json_ev("error", Some(&e), None),
            }
        }
        // End everything and return to idle: what a reset of the card does.
        "cleanup" => {
            sim.card.reset();
            json_ev("ok", None, None)
        }
        _ => json_ev("error", Some("unknown command"), None),
    }
}

fn pager(ui: &Screen, pages: usize, before: usize) -> String {
    json_ev(
        "page",
        None,
        Some(alloc::format!(
            "\"page\":{},\"pages\":{pages},\"turned\":{}",
            ui.page() + 1,
            ui.page() != before
        )),
    )
}

fn fmt_session(t: &Terminal) -> String {
    match (t.active_session(), t.session_state()) {
        (Some(id), Some(st)) => alloc::format!("{} ({})", id, state_name(&st)),
        _ => "none".into(),
    }
}

fn state_name(st: &trusted_core::authz::SessionState) -> &'static str {
    match st {
        trusted_core::authz::SessionState::Receiving { .. } => "receiving",
        trusted_core::authz::SessionState::Reviewing => "reviewing",
        trusted_core::authz::SessionState::Approved => "approved",
        trusted_core::authz::SessionState::Signing => "signing",
        trusted_core::authz::SessionState::Completed => "completed",
        trusted_core::authz::SessionState::Rejected => "rejected",
        trusted_core::authz::SessionState::Cancelled => "cancelled",
        trusted_core::authz::SessionState::Failed(_) => "failed",
    }
}

fn json_ev(kind: &str, detail: Option<&str>, extra: Option<String>) -> String {
    let d = detail
        .map(|s| alloc::format!(",\"detail\":\"{}\"", s.replace('"', "'")))
        .unwrap_or_default();
    let e = extra.map(|s| alloc::format!(",{}", s)).unwrap_or_default();
    alloc::format!("{{\"event\":\"{}\"{}}}", kind, d + &e)
}

// ------------------------------------------------------------- screenshots
/// Write the display's screen as a PNG, drawn by `trusted-display` exactly
/// as the panel is drawn.
fn render_png(screen: &Screen, path: &str) -> Result<(), String> {
    let pages = trusted_display::layout(screen);
    let page = &pages[screen.page().min(pages.len() - 1)];
    let mut frame = trusted_display::Frame::new();
    trusted_display::draw(page, &mut frame);
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, 480, 800);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().map_err(|e| e.to_string())?;
        writer
            .write_image_data(&frame.rgb())
            .map_err(|e| e.to_string())?;
    }
    std::fs::write(path, out).map_err(|e| e.to_string())
}

// ------------------------------------------------------------- server loop
/// Serve the TCP card surface on a thread of its own.
///
/// Every connection is served concurrently: hosts legitimately keep sessions
/// open (a PKCS#11 module holds one per login), and an idle connection must
/// not block the others. Requests are still handled one at a time under the
/// simulator's lock, as one card with one logical channel would.
pub fn spawn_card_surface(
    listener: std::net::TcpListener,
    sim: Arc<Mutex<Sim>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let sim = Arc::clone(&sim);
            std::thread::spawn(move || serve_connection(stream, sim));
        }
    })
}

/// Answer the APDUs of one connection until it closes.
///
/// Each answer goes out as one write, on a socket that holds nothing back.
/// Sent as two, the length and then the body, the second waited on
/// Nagle's algorithm for the client's delayed acknowledgement of the first:
/// about 40 ms for every APDU, two hundred times longer than the answer
/// took to make. A host that signs through the simulator pays per APDU.
fn serve_connection(mut stream: std::net::TcpStream, sim: Arc<Mutex<Sim>>) {
    use std::io::Read;
    let _ = stream.set_nodelay(true);
    loop {
        // 2-byte BE length framing
        let mut hdr = [0u8; 2];
        if stream.read_exact(&mut hdr).is_err() {
            break;
        }
        let n = ((hdr[0] as usize) << 8) | hdr[1] as usize;
        if n == 0 {
            break;
        }
        let mut buf = vec![0u8; n];
        if stream.read_exact(&mut buf).is_err() {
            break;
        }
        let resp = match buf.first() {
            Some(0x01) => {
                let mut s = sim.lock().unwrap();
                match apdu(&mut s, &buf[1..]) {
                    Ok(mut r) => {
                        r.push(0x81);
                        r
                    }
                    Err(sw) => vec![(sw >> 8) as u8, (sw & 0xFF) as u8, 0x81],
                }
            }
            Some(0x02) => {
                let mut s = sim.lock().unwrap();
                // A card reset ends the session and the PIN state;
                // it must not leave a stale result behind.
                s.card.reset();
                vec![0x81]
            }
            _ => vec![0x81],
        };
        let mut answer = Vec::with_capacity(2 + resp.len());
        answer.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        answer.extend_from_slice(&resp);
        let _ = stream.write_all(&answer);
    }
}

pub fn run(card_port: u16, fixtures: &str, audit: &str) -> Result<(), String> {
    run_with_nostr_policy(card_port, fixtures, audit, NostrPolicy::default())
}

pub fn run_with_nostr_policy(
    card_port: u16,
    fixtures: &str,
    audit: &str,
    nostr_policy: NostrPolicy,
) -> Result<(), String> {
    run_with_options(card_port, fixtures, audit, nostr_policy, false)
}

pub fn run_with_options(
    card_port: u16,
    fixtures: &str,
    audit: &str,
    nostr_policy: NostrPolicy,
    auto_approve: bool,
) -> Result<(), String> {
    run_with_generator(card_port, fixtures, audit, nostr_policy, auto_approve, None)
}

/// [`run_with_options`] with a faulty generator in place of the operating
/// system's, to see the device refuse to make a key from it.
pub fn run_with_generator(
    card_port: u16,
    fixtures: &str,
    audit: &str,
    nostr_policy: NostrPolicy,
    auto_approve: bool,
    faulty: Option<FaultyGenerator>,
) -> Result<(), String> {
    let generator: Box<dyn WordSource + Send> = match faulty {
        None => Box::new(OsRandom),
        Some(faulty) => Box::new(faulty),
    };
    let sim = Arc::new(Mutex::new(Sim::with_generator(
        fixtures,
        audit,
        nostr_policy,
        auto_approve,
        generator,
    )?));
    // TCP card surface
    let listener =
        std::net::TcpListener::bind(("127.0.0.1", card_port)).map_err(|e| e.to_string())?;
    eprintln!("trusted-sim: card surface on 127.0.0.1:{card_port}, CA in {fixtures}");
    spawn_card_surface(listener, Arc::clone(&sim));
    // Console loop (trusted local channel)
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let mut s = sim.lock().unwrap();
        let resp = console_command(&mut s, &line);
        println!("{resp}");
        let _ = std::io::stdout().flush();
    }
    Ok(())
}
