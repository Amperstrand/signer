//! Headless trusted-terminal simulator (host only).
//!
//! One process, two surfaces:
//! - TCP card surface (default port 7432): VPCD-shaped 2-byte big-endian
//!   length framing, byte 0x01 = transmit APDU, 0x02 = reset. The profile
//!   APDU set is implemented here exactly as it would be dispatched by the
//!   firmware seam (docs/architecture.md §6). Approval is NOT host-callable:
//!   there is no APPROVE APDU — approval comes only from the local console
//!   (the stand-in for the device touchscreen).
//! - JSON console (stdin/stdout): local user actions (approve/reject/
//!   cancel/pin), screenshots, status. This is the trusted UI channel.
//!
//! Screenshots render the trusted-ui view model onto a 480x800 canvas and
//! encode PNG — the same headless evidence path specte-rs uses for its
//! Robot Framework baselines (pixel identity is not a goal).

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
const W: u32 = 480;
const H: u32 = 800;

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
    fn random_64bit(&mut self) -> u64 {
        let mut b = [0u8; 8];
        let _ = getrandom::fill(&mut b);
        u64::from_be_bytes(b)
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
            &serial_bytes_from(serial.random_64bit()),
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
            nostr_policy,
            nostr_pubkey,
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
                screen_name(&sim.ui),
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
        "page-next" => {
            sim.card.next_page();
            json_ev("ok", None, None)
        }
        "page-prev" => {
            sim.card.prev_page();
            json_ev("ok", None, None)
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

fn screen_name(s: &Screen) -> &'static str {
    match s {
        Screen::Idle { .. } => "idle",
        Screen::Review { .. } => "review",
        Screen::Approved { .. } => "approved",
        Screen::Completed { .. } => "completed",
        Screen::Rejected { .. } => "rejected",
        Screen::Cancelled => "cancelled",
        Screen::Failed { .. } => "failed",
    }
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

// ------------------------------------------------------------- renderer
fn render_png(screen: &Screen, path: &str) -> Result<(), String> {
    let mut fb = vec![0u8; (W * H * 2) as usize];
    draw(screen, &mut fb);
    let png = encode_png(&fb, W, H)?;
    std::fs::write(path, png).map_err(|e| e.to_string())
}

// Manual RGB565 framebuffer drawing (no external simulator crate needed).
struct Fb<'a> {
    buf: &'a mut [u8],
}

impl Fb<'_> {
    fn px(&mut self, x: u32, y: u32, r: u8, g: u8, b: u8) {
        if x >= W || y >= H {
            return;
        }
        let i = ((y * W + x) * 2) as usize;
        let r5 = (r >> 3) as u16;
        let g6 = (g >> 2) as u16;
        let b5 = (b >> 3) as u16;
        let v = (r5 << 11) | (g6 << 5) | b5;
        self.buf[i] = (v >> 8) as u8;
        self.buf[i + 1] = (v & 0xFF) as u8;
    }

    #[allow(clippy::too_many_arguments)]
    fn rect(&mut self, x: u32, y: u32, w: u32, h: u32, r: u8, g: u8, b: u8) {
        for yy in y..y + h {
            for xx in x..x + w {
                self.px(xx, yy, r, g, b);
            }
        }
    }

    fn text(&mut self, x: u32, y: u32, s: &str, big: bool, dark: bool) {
        // Glyphs from the public-domain 8x8 font. A small cell (6x10) shows
        // the font at its own size and clips its last columns; a big cell
        // (8x16) stretches each row twice. Renderer detail, not a security
        // control.
        let (cw, ch) = if big { (8u32, 16u32) } else { (6u32, 10u32) };
        let color = if dark { (20, 20, 20) } else { (230, 230, 230) };
        let shown = s.replace('…', "...");
        for (i, c) in shown.chars().enumerate() {
            glyph(x + i as u32 * cw, y, c, cw, ch, color, self);
        }
    }
}

/// The eight pixel rows of a glyph from the public-domain 8x8 font: ASCII,
/// then Latin-1, then a question mark for anything else.
fn glyph_rows(c: char) -> [u8; 8] {
    match c {
        '\0'..='\u{7F}' => font8x8::legacy::BASIC_LEGACY[c as usize],
        '\u{A0}'..='\u{FF}' => font8x8::legacy::LATIN_LEGACY[c as usize - 0xA0],
        _ => font8x8::legacy::BASIC_LEGACY['?' as usize],
    }
}

fn glyph(x: u32, y: u32, c: char, cw: u32, ch: u32, (r, g, b): (u8, u8, u8), fb: &mut Fb<'_>) {
    let rows = glyph_rows(c);
    let tall = (ch / 8).max(1);
    for (row, bits) in rows.iter().enumerate() {
        for col in 0..cw.min(8) {
            // In this font the least significant bit is the leftmost pixel.
            if bits & (1 << col) != 0 {
                for dy in 0..tall {
                    fb.px(x + col, y + row as u32 * tall + dy, r, g, b);
                }
            }
        }
    }
}

fn draw(screen: &Screen, fb: &mut [u8]) {
    let mut fb = Fb { buf: fb };
    fb.rect(0, 0, W, H, 248, 246, 240); // background
    fb.rect(0, 0, W, 56, 20, 60, 120); // header bar
    let (title, big) = match screen {
        Screen::Idle { ca, keys } => {
            fb.text(16, 80, "TRUSTED TERMINAL - IDLE", true, true);
            fb.text(16, 120, "CA:", false, true);
            fb.text(60, 120, ca, false, true);
            fb.text(16, 150, "Keys:", false, true);
            for (i, k) in keys.iter().enumerate() {
                fb.text(40, 170 + i as u32 * 20, k, false, true);
            }
            (None::<&str>, false)
        }
        Screen::Review {
            title,
            coverage,
            page,
            pages,
            fields,
            selected,
            payload_fp_hex,
        } => {
            fb.text(16, 14, title, true, false);
            fb.text(16, 70, coverage, false, true);
            fb.rect(16, 92, W - 32, 2, 180, 180, 180);
            let per = trusted_ui::FIELDS_PER_PAGE;
            for (i, f) in fields.iter().skip(page * per).take(per).enumerate() {
                let y = 104 + i as u32 * 56;
                fb.text(16, y, f.name.as_str(), false, true);
                fb.text(24, y + 14, f.value.as_str(), false, true);
            }
            fb.text(
                16,
                H - 130,
                &alloc::format!("payload {} · page {}/{}", payload_fp_hex, page + 1, pages),
                false,
                true,
            );
            // Action buttons
            let labels = ["APPROVE", "REJECT", "CANCEL"];
            for (i, l) in labels.iter().enumerate() {
                let (x, y, w, h) = (24, H - 110 + i as u32 * 36, 180, 30);
                let (r, g, b) = if i == *selected {
                    (200, 60, 30)
                } else {
                    (120, 120, 120)
                };
                fb.rect(x, y, w, h, r, g, b);
                fb.text(x + 12, y + 8, l, false, false);
            }
            (None::<&str>, false)
        }
        Screen::Approved { title } => {
            fb.text(16, 14, title, true, false);
            fb.text(16, 120, "APPROVED LOCALLY", true, true);
            fb.text(16, 160, "Waiting for host commit...", false, true);
            (None::<&str>, false)
        }
        Screen::Completed { summary } => {
            fb.text(16, 14, "RESULT", true, false);
            fb.text(16, 120, "SIGNED OK", true, true);
            fb.text(16, 160, summary, false, true);
            (None::<&str>, false)
        }
        Screen::Rejected { reason } => {
            fb.text(16, 14, "REJECTED", true, false);
            fb.text(16, 120, "No signature was produced.", false, true);
            fb.text(16, 150, reason, false, true);
            (None::<&str>, false)
        }
        Screen::Cancelled => {
            fb.text(16, 14, "CANCELLED", true, false);
            fb.text(16, 120, "No signature was produced.", false, true);
            (None::<&str>, false)
        }
        Screen::Failed { code, detail } => {
            fb.text(16, 14, "FAILED", true, false);
            fb.text(16, 120, code, false, true);
            fb.text(16, 150, detail, false, true);
            (None::<&str>, false)
        }
    };
    let _ = (title, big);
}

/// RGB565 framebuffer → PNG (8-bit RGB for portability).
fn encode_png(fb: &[u8], w: u32, h: u32) -> Result<Vec<u8>, String> {
    let mut rgb = Vec::with_capacity((w * h * 3) as usize);
    for px in fb.chunks(2) {
        let v = ((px[0] as u16) << 8) | px[1] as u16;
        let r = ((v >> 11) & 0x1F) as u8;
        let g = ((v >> 5) & 0x3F) as u8;
        let b = (v & 0x1F) as u8;
        rgb.push((r << 3) | (r >> 2));
        rgb.push((g << 2) | (g >> 4));
        rgb.push((b << 3) | (b >> 2));
    }
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().map_err(|e| e.to_string())?;
        writer.write_image_data(&rgb).map_err(|e| e.to_string())?;
    }
    Ok(out)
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

fn serve_connection(mut stream: std::net::TcpStream, sim: Arc<Mutex<Sim>>) {
    use std::io::Read;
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
        let len = (resp.len() as u16).to_be_bytes();
        let _ = stream.write_all(&len);
        let _ = stream.write_all(&resp);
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
