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

#![forbid(unsafe_code)]

extern crate alloc;

use std::io::{BufRead, Write};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use trusted_backend::{MultiBackend, SoftwareBackend};
use trusted_ca::{
    assemble_certificate, bitstring_der, build_name, cert_pem, der_seq, ext_der, serial_bytes_from,
    tbs_der, tlv, validity_der, CaIdentity, OID_O,
};
pub use trusted_card::{apdu, PROFILE_AID};
use trusted_card::{standard_terminal, Card};
use trusted_core::app::SerialSource;
use trusted_core::audit::{AuditEvent, AuditSink};
use trusted_core::backend::SignBackend;
use trusted_core::clock::TrustedClock;
use trusted_core::Terminal;
use trusted_nostr::{software::NostrSoftwareBackend, NostrPolicy};
use trusted_ui::Screen;

pub const CARD_PORT_DEFAULT: u16 = 7432;
pub const SIM_PIN: &str = "123456";
// ------------------------------------------------------------- clock/rng
struct WallClock;

impl TrustedClock for WallClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
    fn source(&self) -> &'static str {
        "host-sim-wall"
    }
}

struct OsSerial;

impl SerialSource for OsSerial {
    fn random_64bit(&mut self) -> Result<u64, trusted_core::rng::Refusal> {
        let mut b = [0u8; 8];
        let _ = getrandom::fill(&mut b);
        Ok(u64::from_be_bytes(b))
    }
}

fn random_32() -> [u8; 32] {
    let mut b = [0u8; 32];
    let _ = getrandom::fill(&mut b);
    b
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
        let seed = random_32();
        let mut backend = SoftwareBackend::import_key(1, "ca-root", &seed).map_err(|_| "keygen")?;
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
        let mut serial = OsSerial;
        let bc = der_seq(&[&tlv(0x01, &[0xFF])]); // CA:TRUE
        let ku = bitstring_der(1, &[0x06]); // keyCertSign|cRLSign
        let ski_ext = tlv(0x04, &ski);
        let exts = der_seq(&[
            &ext_der("2.5.29.19", true, &bc),
            &ext_der("2.5.29.15", true, &ku),
            &ext_der("2.5.29.14", false, &ski_ext),
        ]);
        let now = WallClock.now_ms() / 1000;
        let tbs = tbs_der(
            &serial_bytes_from(serial.random_64bit().map_err(|_| "serial")?),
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
        let terminal = standard_terminal(
            Box::new(backend),
            CaIdentity {
                name_der: identity.name_der,
                display: identity.display.clone(),
                key_id: 1,
                ski,
            },
            Some((nostr_policy, nostr_pubkey)),
            Box::new(WallClock),
            Box::new(OsSerial),
            Box::new(FileAudit {
                path: audit_path.to_string(),
            }),
        );
        let mut card = Card::new(terminal, &identity.display)?;
        card.set_auto_approve(auto_approve);
        Ok(Sim {
            card,
            ca_pem,
            nostr_pubkey,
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
                "{{\"screen\":\"{}\",\"session\":\"{}\"}}",
                sim.ui.name(),
                fmt_session(&sim.terminal)
            );
            json_ev("state", None, Some(alloc::format!("\"data\":{data}")))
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
    let sim = Arc::new(Mutex::new(Sim::new_with_options(
        fixtures,
        audit,
        nostr_policy,
        auto_approve,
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
