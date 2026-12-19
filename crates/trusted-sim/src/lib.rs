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
    tbs_der, tlv, validity_der, CaApplication, CaIdentity, IssuancePolicy, OID_O,
};
use trusted_core::app::{DigestApplication, SerialSource};
use trusted_core::audit::{AuditEvent, AuditSink};
use trusted_core::backend::SignBackend;
use trusted_core::clock::TrustedClock;
use trusted_core::error::TerminalError;
use trusted_core::Terminal;
use trusted_firmware::FirmwareManifestApplication;
use trusted_nostr::{software::NostrSoftwareBackend, NostrApplication, NostrPolicy};
use trusted_ui::Screen;

pub const CARD_PORT_DEFAULT: u16 = 7432;
pub const PROFILE_AID: [u8; 5] = [0xF0, 0x54, 0x54, 0x50, 0x01];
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
            let line = alloc::format!(
                "{{\"seq\":{},\"op\":\"{}\",\"app\":\"{}\",\"key_id\":{},\"session\":{},\"op_id\":{},\"content_fp\":\"{}\",\"decision\":\"{}\",\"signing\":\"{}\",\"ts_ms\":{},\"ts_provenance\":\"{}\"}}\n",
                ev.seq,
                ev.op.name(),
                ev.app.map(|a| a.name()).unwrap_or("none"),
                ev.key_id.map(|k| k.to_string()).unwrap_or("none".into()),
                ev.session.map(|s| s.to_string()).unwrap_or("none".into()),
                ev.op_id.map(|o| o.to_string()).unwrap_or("none".into()),
                ev.content_fp.map(|c| hex(&c[..8])).unwrap_or_default(),
                ev.decision.unwrap_or(""),
                ev.signing.unwrap_or(""),
                ev.ts_ms,
                ev.ts_provenance,
            );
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
pub struct Sim {
    pub terminal: Terminal,
    pub ui: Screen,
    pub card_selected: bool,
    pub pin_verified: bool,
    /// Finalized result of the last completed session. It is only readable
    /// while that exact session is still active and completed.
    pub result: Vec<u8>,
    result_session: Option<u32>,
    pub ca_pem: String,
    pub ca_display: String,
    pub nostr_pubkey: [u8; 32],
    auto_approve: bool,
    last_error: Option<TerminalError>,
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

        // --- terminal with CA, digest, firmware, and Nostr applications ---
        let ca_app = CaApplication {
            identity: CaIdentity {
                name_der: identity.name_der,
                display: identity.display.clone(),
                key_id: 1,
                ski,
            },
            policy: IssuancePolicy::default(),
        };
        let terminal = Terminal::new(
            alloc::vec![
                Box::new(ca_app),
                Box::new(DigestApplication),
                Box::new(FirmwareManifestApplication::new(
                    trusted_firmware::FirmwarePolicy::default(),
                )),
                Box::new(NostrApplication::new(nostr_policy, nostr_pubkey)),
            ],
            Box::new(backend),
            Box::new(WallClock),
            Box::new(OsSerial),
            Box::new(FileAudit {
                path: audit_path.to_string(),
            }),
        );
        let keys = terminal
            .backend()
            .discover()
            .map_err(|e| alloc::format!("{e:?}"))?
            .iter()
            .map(|d| {
                alloc::format!(
                    "id {} · {} · {}",
                    d.key_id,
                    d.label,
                    d.origin == trusted_core::backend::KeyOrigin::Generated
                )
            })
            .collect();
        let ui = Screen::Idle {
            ca: identity.display.clone(),
            keys,
        };
        let ca_display = identity.display.clone();
        Ok(Sim {
            terminal,
            ui,
            card_selected: false,
            pin_verified: false,
            result: Vec::new(),
            result_session: None,
            ca_pem,
            ca_display,
            nostr_pubkey,
            auto_approve,
            last_error: None,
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

    /// Last terminal error observed by the APDU surface (diagnostics only).
    pub fn last_error(&self) -> Option<&TerminalError> {
        self.last_error.as_ref()
    }

    fn clear_result(&mut self) {
        self.result.clear();
        self.result_session = None;
    }

    fn result_available(&self) -> bool {
        self.result_session.is_some()
            && self.result_session == self.terminal.active_session()
            && matches!(
                self.terminal.session_state(),
                Some(trusted_core::authz::SessionState::Completed)
            )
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

// ------------------------------------------------------------- APDU layer
/// Process one profile APDU; returns response bytes (data + SW) and mutates
/// sim state exactly like the firmware seam would.
pub fn apdu(sim: &mut Sim, apdu: &[u8]) -> Result<Vec<u8>, u16> {
    if apdu.len() < 4 {
        return Err(0x6E00);
    }
    let cla = apdu[0];
    let ins = apdu[1];
    let p1 = apdu[2];
    let p2 = apdu[3];
    // ISO 7816-4 short APDU: [CLA INS P1 P2 [Lc data [Le]]]. Accept the
    // case-1 (4 byte) form and at most one trailing Le byte. A short or
    // over-long Lc is a malformed APDU, never silently truncated.
    let (data, le) = if apdu.len() == 4 {
        (&apdu[4..4], 0usize)
    } else {
        let lc = apdu[4] as usize;
        if apdu.len() < 5 + lc || apdu.len() > 5 + lc + 1 {
            return Err(0x6700);
        }
        let le = if apdu.len() == 5 + lc + 1 {
            apdu[5 + lc] as usize
        } else {
            0
        };
        (&apdu[5..5 + lc], le)
    };
    if (ins == 0xA4 && cla != 0x00) || (ins != 0xA4 && cla != 0x80) {
        return Err(0x6E00);
    }

    match ins {
        // SELECT AID
        0xA4 => {
            if data == PROFILE_AID {
                sim.card_selected = true;
                Ok(vec![0x90, 0x00])
            } else {
                Err(0x6A82)
            }
        }
        // VERIFY (PIN)
        0x20 => {
            if !sim.card_selected {
                return Err(0x6A86);
            }
            let pin = data
                .iter()
                .take_while(|&&b| b != 0xFF && b != 0x00)
                .cloned()
                .collect::<Vec<_>>();
            match sim.terminal.verify_pin(&pin) {
                Ok(()) => {
                    sim.pin_verified = true;
                    Ok(vec![0x90, 0x00])
                }
                Err(e) => {
                    sim.last_error = Some(e.clone());
                    Err(match e {
                        TerminalError::PinWrong { tries_left } => 0x63C0 | tries_left as u16,
                        TerminalError::PinLocked => 0x6983,
                        _ => 0x6982,
                    })
                }
            }
        }
        // TT_BEGIN: P1 = application id, P2 = mechanism (0 defaults to the
        // application's content-aware mechanism). Returns the session id.
        0x50 => {
            if !sim.card_selected || !sim.pin_verified {
                return Err(0x6982);
            }
            if data.len() != 4 {
                return Err(0x6A80);
            }
            let total = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
            let mechanism = if p2 == 0 { 0x01 } else { p2 };
            // Key selection is device policy, not a host parameter: the
            // Nostr application uses key 2; the other applications use key 1.
            let key_id = if p1 == trusted_core::content::AppId::NostrEvent.code() {
                2
            } else {
                1
            };
            match sim.terminal.begin(p1, key_id, mechanism, total) {
                Ok(session_id) => {
                    sim.clear_result();
                    Ok(u32_to_bytes(session_id)
                        .into_iter()
                        .chain([0x90, 0x00])
                        .collect())
                }
                Err(e) => {
                    sim.last_error = Some(e.clone());
                    Err(begin_err(&e))
                }
            }
        }
        // TT_CHUNK
        0x51 => {
            sim.terminal.chunk(data).map_err(|e| -> u16 {
                sim.last_error = Some(e.clone());
                chunk_err(&e)
            })?;
            Ok(vec![0x90, 0x00])
        }
        // TT_REVIEW
        0x52 => {
            // A review is interpreted once. Later pages are served from the
            // stored review view; calling review() again would be a state
            // error (Reviewing -> Reviewing) and must not lose the view.
            if sim.terminal.session_state() != Some(trusted_core::authz::SessionState::Reviewing) {
                sim.terminal.review().map_err(|e| -> u16 {
                    sim.last_error = Some(e.clone());
                    sim.ui = Screen::Failed {
                        code: e.code().into(),
                        detail: e.detail().into(),
                    };
                    review_err(&e)
                })?;
            }
            let review = sim.terminal.review_view().ok_or(0x6A80_u16)?.clone();
            let fp = sim.terminal.payload_digest().unwrap_or([0; 32]);
            // Test-only PKCS#11 compatibility: no UI is present in that
            // process, so the simulator can auto-approve the reviewed
            // request. Never enable this in a real signer build.
            if sim.auto_approve {
                let _ = sim.terminal.approve();
            }
            let page = p1 as usize;
            let fields = &review.view.fields;
            let per = trusted_ui::FIELDS_PER_PAGE;
            let pages = fields.len().div_ceil(per).max(1);
            if page >= pages {
                return Err(0x6A86);
            }
            let mut out = vec![pages as u8];
            out.extend_from_slice(&fp);
            for f in fields.iter().skip(page * per).take(per) {
                out.push(f.name.len() as u8);
                out.extend_from_slice(f.name.as_bytes());
                let mut vlen = f.value.len().min(200);
                while vlen > 0 && !f.value.is_char_boundary(vlen) {
                    vlen -= 1;
                }
                let mut value = f.value[..vlen].to_string();
                if vlen < f.value.len() {
                    value.push('…');
                }
                out.push(value.len() as u8);
                out.extend_from_slice(value.as_bytes());
            }
            // Sync the trusted UI to the page the host asked for.
            sim.ui = Screen::review(
                review.view.title.clone(),
                review.view.coverage.label(),
                fields.clone(),
                hex(&fp[..8]),
            );
            if let Screen::Review { page: ui_page, .. } = &mut sim.ui {
                *ui_page = page;
            }
            Ok(out.into_iter().chain([0x90, 0x00]).collect())
        }
        // TT_COMMIT (sign + finalize). Fails without UI approval (6985).
        0x57 => {
            match sim.terminal.session_state() {
                Some(trusted_core::authz::SessionState::Approved) => {}
                Some(trusted_core::authz::SessionState::Rejected) => return Err(0x6985),
                Some(trusted_core::authz::SessionState::Cancelled) => return Err(0x6985),
                _ => return Err(0x6982), // not approved
            }
            match sim.terminal.sign_and_result() {
                Ok(out) => {
                    sim.result = out;
                    sim.result_session = sim.terminal.active_session();
                    sim.ui = Screen::Completed {
                        summary: alloc::format!("{} signed, {} bytes", "request", sim.result.len()),
                    };
                    Ok(vec![0x90, 0x00])
                }
                Err(e) => {
                    sim.last_error = Some(e.clone());
                    sim.clear_result();
                    sim.ui = Screen::Failed {
                        code: e.code().into(),
                        detail: e.detail().into(),
                    };
                    Err(0x6A80)
                }
            }
        }
        // TT_RESULT_LEN
        0x58 => {
            if !sim.result_available() {
                return Err(0x6985);
            }
            let mut out = vec![0x01u8];
            out.extend_from_slice(&(sim.result.len() as u32).to_be_bytes());
            Ok(out.into_iter().chain([0x90, 0x00]).collect())
        }
        // TT_RESULT_CHUNK (P1P2 = offset BE)
        0x59 => {
            if !sim.result_available() {
                return Err(0x6985);
            }
            let off = ((p1 as usize) << 8) | p2 as usize;
            let le = if le == 0 { 256 } else { le };
            if off >= sim.result.len() {
                return Err(0x6A86);
            }
            let end = (off + le).min(sim.result.len());
            Ok(sim.result[off..end]
                .iter()
                .copied()
                .chain([0x90, 0x00])
                .collect())
        }
        // TT_STATUS
        0x5A => {
            let st = match sim.terminal.session_state() {
                None => 0x00,
                Some(trusted_core::authz::SessionState::Receiving { .. }) => 0x01,
                Some(trusted_core::authz::SessionState::Reviewing) => 0x02,
                Some(trusted_core::authz::SessionState::Approved) => 0x03,
                Some(trusted_core::authz::SessionState::Signing) => 0x04,
                Some(trusted_core::authz::SessionState::Completed) => 0x05,
                Some(trusted_core::authz::SessionState::Rejected) => 0x06,
                Some(trusted_core::authz::SessionState::Cancelled) => 0x07,
                Some(trusted_core::authz::SessionState::Failed(_)) => 0x08,
            };
            Ok(vec![st, 0x90, 0x00])
        }
        // TT_REJECT (host may only say NO)
        0x55 => {
            sim.terminal.reject("host-reject").map_err(|_| 0x6A86_u16)?;
            sim.clear_result();
            sim.ui = Screen::Rejected {
                reason: "rejected by host (host can only say no)".into(),
            };
            Ok(vec![0x90, 0x00])
        }
        // TT_CANCEL
        0x56 => {
            sim.terminal.cancel().map_err(|_| 0x6A86_u16)?;
            sim.clear_result();
            sim.ui = Screen::Cancelled;
            Ok(vec![0x90, 0x00])
        }
        _ => Err(0x6D00),
    }
}

fn u32_to_bytes(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

fn begin_err(e: &TerminalError) -> u16 {
    match e {
        TerminalError::TooLarge { .. } => 0x6A80,
        TerminalError::Unsupported(_) => 0x6A86,
        _ => 0x6A80,
    }
}

fn chunk_err(e: &TerminalError) -> u16 {
    match e {
        TerminalError::ChunkOutsideReceiving => 0x6982,
        TerminalError::TooLarge { .. } => 0x6700,
        _ => 0x6A80,
    }
}

fn review_err(e: &TerminalError) -> u16 {
    match e {
        TerminalError::MalformedContent(_) => 0x6A80,
        TerminalError::Unsupported(_) => 0x6A86,
        TerminalError::PolicyRejected(_) => 0x6985,
        _ => 0x6A80,
    }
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
        "approve" => {
            let r = sim.terminal.approve();
            match r {
                Ok(()) => {
                    sim.ui = Screen::Approved {
                        title: "Request approved".into(),
                    };
                    json_ev("approved", None, None)
                }
                Err(e) => json_ev(
                    "error",
                    Some(&alloc::format!("{}: {}", e.code(), e.detail())),
                    None,
                ),
            }
        }
        "reject" => {
            let r = sim.terminal.reject("local-reject");
            match r {
                Ok(()) => {
                    sim.clear_result();
                    sim.ui = Screen::Rejected {
                        reason: "rejected locally".into(),
                    };
                    json_ev("rejected", None, None)
                }
                Err(e) => json_ev(
                    "error",
                    Some(&alloc::format!("{}: {}", e.code(), e.detail())),
                    None,
                ),
            }
        }
        "cancel" => {
            let r = sim.terminal.cancel();
            match r {
                Ok(()) => {
                    sim.clear_result();
                    sim.ui = Screen::Cancelled;
                    json_ev("cancelled", None, None)
                }
                Err(e) => json_ev(
                    "error",
                    Some(&alloc::format!("{}: {}", e.code(), e.detail())),
                    None,
                ),
            }
        }
        "next" => {
            sim.ui.next_action();
            json_ev("ok", None, None)
        }
        "page-next" => {
            sim.ui.next_page();
            json_ev("ok", None, None)
        }
        "page-prev" => {
            sim.ui.prev_page();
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
        "cleanup" => {
            sim.terminal.cleanup();
            sim.clear_result();
            sim.pin_verified = false;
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
        // 8x16 (big) or 6x10 glyphs drawn from the mono font bitmaps via
        // a full embedded-graphics text stack would be heavier than this
        // host simulator needs; draw with a simple 5x7 bitmap font instead.
        // Renderer detail, not a security control.
        let (cw, ch) = if big { (8u32, 16u32) } else { (6u32, 10u32) };
        let color = if dark { (20, 20, 20) } else { (230, 230, 230) };
        for (i, ch_) in s.chars().enumerate() {
            glyph(x + i as u32 * cw, y, ch_, cw, ch, color, self);
        }
    }
}

fn glyph(x: u32, y: u32, c: char, cw: u32, ch: u32, (r, g, b): (u8, u8, u8), fb: &mut Fb<'_>) {
    // Minimal 5x7 bitmap font for the ASCII subset used by review screens.
    let idx = font_index(c);
    let rows: [u8; 7] = FONT5X7.get(idx).map(|r| **r).unwrap_or([0u8; 7]);
    for (row, &bits) in rows.iter().enumerate() {
        for col in 0..5usize {
            if bits & (0x40 >> col) != 0 {
                let scale = (ch / 7).max(1);
                for sy in 0..scale {
                    for sx in 0..(cw / 5).max(1) {
                        fb.px(
                            x + col as u32 * (cw / 5).max(1) + sx,
                            y + row as u32 * scale + sy,
                            r,
                            g,
                            b,
                        );
                    }
                }
            }
        }
    }
}

fn font_index(c: char) -> usize {
    let i = c as usize;
    if (32..127).contains(&i) {
        i - 32
    } else {
        31 // '?'
    }
}

const FONT5X7: &[&[u8; 7]] = &[
    &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    &[0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
    &[0x0A, 0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00],
    &[0x0A, 0x0A, 0x1F, 0x0A, 0x1F, 0x0A, 0x0A],
    &[0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04],
    &[0x18, 0x01, 0x02, 0x04, 0x08, 0x10, 0x03],
    &[0x0E, 0x11, 0x08, 0x04, 0x08, 0x11, 0x0E],
    &[0x04, 0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00],
    &[0x04, 0x08, 0x08, 0x08, 0x08, 0x08, 0x04],
    &[0x04, 0x02, 0x02, 0x02, 0x02, 0x02, 0x04],
    &[0x00, 0x04, 0x15, 0x08, 0x15, 0x04, 0x00],
    &[0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
    &[0x00, 0x00, 0x00, 0x00, 0x0C, 0x04, 0x08],
    &[0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
    &[0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
    &[0x01, 0x02, 0x04, 0x04, 0x08, 0x10, 0x00],
    &[0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
    &[0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
    &[0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
    &[0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E],
    &[0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
    &[0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
    &[0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
    &[0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
    &[0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
    &[0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x1C],
    &[0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
    &[0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x04, 0x08],
    &[0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
    &[0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
    &[0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08],
    &[0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04],
    &[0x0E, 0x11, 0x15, 0x15, 0x0E, 0x04, 0x0E],
    &[0x04, 0x0A, 0x11, 0x11, 0x1F, 0x11, 0x11],
    &[0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
    &[0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
    &[0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
    &[0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
    &[0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
    &[0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
    &[0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
    &[0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
    &[0x01, 0x01, 0x01, 0x01, 0x11, 0x11, 0x0E],
    &[0x12, 0x12, 0x14, 0x18, 0x14, 0x12, 0x12],
    &[0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
    &[0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
    &[0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
    &[0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
    &[0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
    &[0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
    &[0x1E, 0x11, 0x11, 0x1E, 0x12, 0x11, 0x11],
    &[0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
    &[0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
    &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
    &[0x11, 0x11, 0x11, 0x11, 0x0A, 0x0A, 0x04],
    &[0x11, 0x11, 0x15, 0x15, 0x15, 0x0A, 0x0A],
    &[0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
    &[0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
    &[0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
    &[0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E],
    &[0x00, 0x10, 0x08, 0x04, 0x02, 0x01, 0x00],
    &[0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E],
    &[0x04, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00],
    &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
    &[0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    &[0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
    &[0x00, 0x00, 0x00, 0x00, 0x00, 0x1F, 0x00],
    &[0x00, 0x02, 0x04, 0x08, 0x10, 0x08, 0x04],
    &[0x0E, 0x11, 0x11, 0x11, 0x11, 0x0E, 0x00],
    &[0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
    &[0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x00],
    &[0x0E, 0x11, 0x01, 0x06, 0x01, 0x11, 0x0E],
    &[0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
    &[0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
    &[0x0E, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x0E],
    &[0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
    &[0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
    &[0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x1C],
    &[0x00, 0x00, 0x04, 0x00, 0x04, 0x00, 0x00],
    &[0x00, 0x00, 0x04, 0x00, 0x04, 0x04, 0x08],
    &[0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02],
    &[0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00],
    &[0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08],
    &[0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04],
    &[0x0E, 0x11, 0x15, 0x15, 0x0E, 0x04, 0x0E],
    &[0x04, 0x0A, 0x11, 0x11, 0x1F, 0x11, 0x11],
    &[0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
    &[0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
    &[0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
    &[0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
    &[0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
    &[0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
    &[0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
    &[0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
    &[0x01, 0x01, 0x01, 0x01, 0x11, 0x11, 0x0E],
    &[0x12, 0x12, 0x14, 0x18, 0x14, 0x12, 0x12],
    &[0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
    &[0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
    &[0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
    &[0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
    &[0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
    &[0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
    &[0x1E, 0x11, 0x11, 0x1E, 0x12, 0x11, 0x11],
    &[0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
    &[0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
    &[0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
];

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
    let sim2 = Arc::clone(&sim);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            loop {
                // 2-byte BE length framing
                let mut hdr = [0u8; 2];
                use std::io::Read;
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
                        let mut s = sim2.lock().unwrap();
                        match apdu(&mut s, &buf[1..]) {
                            Ok(mut r) => {
                                r.push(0x81);
                                r
                            }
                            Err(sw) => vec![(sw >> 8) as u8, (sw & 0xFF) as u8, 0x81],
                        }
                    }
                    Some(0x02) => {
                        let mut s = sim2.lock().unwrap();
                        // A card reset ends the session and the PIN state;
                        // it must not leave a stale result behind.
                        s.terminal.cleanup();
                        s.clear_result();
                        s.card_selected = false;
                        s.pin_verified = false;
                        vec![0x81]
                    }
                    _ => vec![0x81],
                };
                let len = (resp.len() as u16).to_be_bytes();
                let _ = stream.write_all(&len);
                let _ = stream.write_all(&resp);
            }
        }
    });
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
