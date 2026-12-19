//! Simulator integration tests: the same APDU surface the firmware seam
//! will expose, driven without TCP. The Python demo covers the socket path
//! and OpenSSL verification; these tests pin the protocol invariants.

use trusted_sim::{apdu, console_command, Sim, PROFILE_AID, SIM_PIN};

const CSR: &[u8] = include_bytes!("../../trusted-ca/fixtures/csr_good.der");
const PIN_APDU: [u8; 13] = [
    0x80, 0x20, 0x00, 0x00, 0x08, b'1', b'2', b'3', b'4', b'5', b'6', 0xFF, 0xFF,
];

struct Harness {
    sim: Sim,
    dir: std::path::PathBuf,
}

impl Harness {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("signer-sim-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fixtures = dir.join("fixtures");
        let audit = dir.join("audit.jsonl");
        let sim = Sim::new(fixtures.to_str().unwrap(), audit.to_str().unwrap()).unwrap();
        Self { sim, dir }
    }

    fn select(&mut self) -> Result<Vec<u8>, u16> {
        let mut a = vec![0x00, 0xA4, 0x04, 0x00, 0x05];
        a.extend_from_slice(&PROFILE_AID);
        apdu(&mut self.sim, &a)
    }

    fn verify(&mut self) -> Result<Vec<u8>, u16> {
        apdu(&mut self.sim, &PIN_APDU)
    }

    fn begin(&mut self, app: u8, mech: u8, total: usize) -> Result<Vec<u8>, u16> {
        let mut a = vec![0x80, 0x50, app, mech, 0x04];
        a.extend_from_slice(&(total as u32).to_be_bytes());
        apdu(&mut self.sim, &a)
    }

    fn chunk(&mut self, data: &[u8]) -> Result<Vec<u8>, u16> {
        let mut a = vec![0x80, 0x51, 0x00, 0x00, data.len() as u8];
        a.extend_from_slice(data);
        apdu(&mut self.sim, &a)
    }

    fn review(&mut self) -> Result<Vec<u8>, u16> {
        apdu(&mut self.sim, &[0x80, 0x52, 0x00, 0x00])
    }

    fn commit(&mut self) -> Result<Vec<u8>, u16> {
        apdu(&mut self.sim, &[0x80, 0x57, 0x00, 0x00])
    }

    fn result_len(&mut self) -> Result<Vec<u8>, u16> {
        apdu(&mut self.sim, &[0x80, 0x58, 0x00, 0x00])
    }

    fn result_chunk(&mut self, off: usize) -> Result<Vec<u8>, u16> {
        apdu(
            &mut self.sim,
            &[0x80, 0x59, (off >> 8) as u8, (off & 0xff) as u8],
        )
    }

    fn console(&mut self, cmd: &str) -> String {
        console_command(&mut self.sim, cmd)
    }

    fn fetch_result(&mut self) -> Option<Vec<u8>> {
        let len_resp = self.result_len().ok()?;
        if len_resp.len() < 5 {
            return None;
        }
        let len = u32::from_be_bytes([len_resp[1], len_resp[2], len_resp[3], len_resp[4]]) as usize;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let chunk = self.result_chunk(out.len()).ok()?;
            if chunk.len() < 2 || chunk[chunk.len() - 2..] != [0x90, 0x00] {
                return None;
            }
            out.extend_from_slice(&chunk[..chunk.len() - 2]);
        }
        Some(out)
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn digest_flow(h: &mut Harness) -> (Vec<u8>, [u8; 32]) {
    use sha2::Digest;
    assert_eq!(h.select().unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.verify().unwrap(), vec![0x90, 0x00]);
    let digest: [u8; 32] = sha2::Sha256::digest(b"sim digest").into();
    let begin = h.begin(0x02, 0x02, 32).unwrap();
    assert_eq!(begin[4..], [0x90, 0x00]);
    assert_eq!(h.chunk(&digest).unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.review().unwrap()[0], 1); // one page
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    assert_eq!(h.console(r#"{"cmd":"approve"}"#), r#"{"event":"approved"}"#);
    assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
    let raw = h.fetch_result().unwrap();
    assert_eq!(raw.len(), 64);
    (raw, digest)
}

fn firmware_manifest() -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(b"SGNFW1");
    m.extend_from_slice(&1u16.to_be_bytes());
    m.push(9);
    m.extend_from_slice(b"stm32f469");
    m.push(10);
    m.extend_from_slice(b"2026.12.19");
    m.extend_from_slice(&1024u64.to_be_bytes());
    m.extend_from_slice(&[0xCDu8; 32]);
    m.extend_from_slice(&7u64.to_be_bytes());
    m
}

#[test]
fn firmware_manifest_flow_returns_der_signature() {
    let mut h = Harness::new("firmware");
    assert_eq!(h.select().unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.verify().unwrap(), vec![0x90, 0x00]);
    let manifest = firmware_manifest();
    let begin = h.begin(0x16, 0x01, manifest.len()).unwrap();
    assert_eq!(begin[4..], [0x90, 0x00]);
    for chunk in manifest.chunks(255) {
        assert_eq!(h.chunk(chunk).unwrap(), vec![0x90, 0x00]);
    }
    let review = h.review().unwrap();
    assert_eq!(review.last().unwrap(), &0x00);
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    assert_eq!(h.console(r#"{"cmd":"approve"}"#), r#"{"event":"approved"}"#);
    assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
    let sig = h.fetch_result().unwrap();
    assert!(sig.len() > 64);
    assert_eq!(sig[0], 0x30); // DER SEQUENCE
    assert_eq!(h.console(r#"{"cmd":"cleanup"}"#), r#"{"event":"ok"}"#);
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
}

#[test]
fn digest_signing_is_bound_to_approval_and_session() {
    let mut h = Harness::new("digest");
    let (raw, digest) = digest_flow(&mut h);
    assert!(h.sim.terminal.backend().verify(1, &digest, &raw).unwrap());
    // cleanup invalidates the result handle
    assert_eq!(h.console(r#"{"cmd":"cleanup"}"#), r#"{"event":"ok"}"#);
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
}

#[test]
fn ca_flow_issues_certificate_and_rejects_early_commit() {
    let mut h = Harness::new("ca");
    assert_eq!(h.select().unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.verify().unwrap(), vec![0x90, 0x00]);
    let begin = h.begin(0x01, 0x01, CSR.len()).unwrap();
    assert_eq!(begin[4..], [0x90, 0x00]);
    for chunk in CSR.chunks(255) {
        assert_eq!(h.chunk(chunk).unwrap(), vec![0x90, 0x00]);
    }
    let review = h.review().unwrap();
    assert_eq!(review.last().unwrap(), &0x00);
    assert_eq!(review[review.len() - 2], 0x90);
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    assert_eq!(h.console(r#"{"cmd":"approve"}"#), r#"{"event":"approved"}"#);
    assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
    let cert = h.fetch_result().unwrap();
    assert!(cert.len() > 100);
    assert_eq!(cert[0], 0x30); // Certificate SEQUENCE
                               // A new session cannot read the old result.
    h.verify().unwrap();
    h.begin(0x02, 0x02, 32).unwrap();
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
}

fn nostr_event(pubkey: &[u8; 32], kind: u64) -> Vec<u8> {
    let mut pubkey_hex = String::new();
    for b in pubkey {
        pubkey_hex.push_str(&format!("{b:02x}"));
    }
    serde_json::to_vec(&serde_json::json!({
        "pubkey": pubkey_hex,
        "created_at": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        "kind": kind,
        "tags": [["t", "signer"], ["client", "sim"]],
        "content": "Hello from the trusted signer simulator"
    }))
    .unwrap()
}

#[test]
fn nostr_flow_signs_the_event_id() {
    let mut h = Harness::new("nostr");
    assert_eq!(h.select().unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.verify().unwrap(), vec![0x90, 0x00]);
    let pubkey = *h.sim.nostr_pubkey();
    let event = nostr_event(&pubkey, 1);
    let begin = h.begin(0x17, 0x03, event.len()).unwrap();
    assert_eq!(begin[4..], [0x90, 0x00]);
    for chunk in event.chunks(255) {
        assert_eq!(h.chunk(chunk).unwrap(), vec![0x90, 0x00]);
    }
    let review = h.review().unwrap();
    assert_eq!(review.last().unwrap(), &0x00);
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    assert_eq!(h.console(r#"{"cmd":"approve"}"#), r#"{"event":"approved"}"#);
    assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
    let sig = h.fetch_result().unwrap();
    assert_eq!(sig.len(), 64);
    let parsed = trusted_nostr::event::parse_unsigned(&event).unwrap();
    assert!(h
        .sim
        .terminal
        .backend()
        .verify_schnorr(2, &parsed.event_id, &sig)
        .unwrap());

    // Policy rejects a kind the device is not configured to sign.
    let bad = nostr_event(&pubkey, 2);
    let begin = h.begin(0x17, 0x03, bad.len()).unwrap();
    assert_eq!(begin[4..], [0x90, 0x00]);
    for chunk in bad.chunks(255) {
        h.chunk(chunk).unwrap();
    }
    assert_eq!(h.review().unwrap_err(), 0x6985);
}

#[test]
fn wrong_pin_reports_remaining_tries_then_locks() {
    let mut h = Harness::new("pin");
    assert_eq!(h.select().unwrap(), vec![0x90, 0x00]);
    let wrong = [
        0x80u8, 0x20, 0x00, 0x00, 0x08, b'0', b'0', b'0', b'0', b'0', b'0', 0xFF, 0xFF,
    ];
    assert_eq!(apdu(&mut h.sim, &wrong).unwrap_err(), 0x63C2);
    assert_eq!(apdu(&mut h.sim, &wrong).unwrap_err(), 0x63C1);
    assert_eq!(apdu(&mut h.sim, &wrong).unwrap_err(), 0x6983);
}

#[test]
fn status_json_is_valid_and_actions_never_approve_from_host() {
    let mut h = Harness::new("protocol");
    let status = h.console(r#"{"cmd":"status"}"#);
    let v: serde_json::Value = serde_json::from_str(&status).unwrap();
    assert_eq!(v["event"], "state");
    assert_eq!(v["data"]["screen"], "idle");
    // No APPROVE APDU exists in the profile.
    assert_eq!(
        apdu(&mut h.sim, &[0x80, 0x54, 0x00, 0x00]).unwrap_err(),
        0x6D00
    );
    // Malformed Lc and wrong CLA are rejected, not silently truncated.
    assert_eq!(
        apdu(&mut h.sim, &[0x80, 0x51, 0x00, 0x00, 0xFF, 0x01]).unwrap_err(),
        0x6700
    );
    assert_eq!(
        apdu(&mut h.sim, &[0x00, 0x51, 0x00, 0x00, 0x00]).unwrap_err(),
        0x6E00
    );
    // The PIN in the simulator is the documented default.
    assert_eq!(SIM_PIN, "123456");
}

#[test]
fn public_keys_are_read_without_the_pin() {
    let mut h = Harness::new("pubkey");
    // Before SELECT the profile is not active.
    assert_eq!(
        apdu(&mut h.sim, &[0x80, 0x5B, 0x01, 0x00]).unwrap_err(),
        0x6982
    );
    assert_eq!(h.select().unwrap(), vec![0x90, 0x00]);
    // Key 1 is the P-256 CA key: algorithm 01 and its 65-byte point, with
    // no PIN ever sent.
    let r = apdu(&mut h.sim, &[0x80, 0x5B, 0x01, 0x00]).unwrap();
    assert_eq!(r[0], 0x01);
    assert_eq!(r.len(), 1 + 65 + 2);
    assert_eq!(r[r.len() - 2..], [0x90, 0x00]);
    let pk = h.sim.terminal.backend().public_key(1).unwrap();
    assert_eq!(r[1], 0x04);
    assert_eq!(r[1..1 + 65], pk.point[..]);
    // Key 2 is the Nostr key: algorithm 02 and its 32-byte x-only
    // coordinate.
    let r = apdu(&mut h.sim, &[0x80, 0x5B, 0x02, 0x00]).unwrap();
    assert_eq!(r[0], 0x02);
    assert_eq!(r.len(), 1 + 32 + 2);
    assert_eq!(r[1..33], h.sim.nostr_pubkey()[..]);
    // An unknown key, data, or any other P2 is refused.
    assert_eq!(
        apdu(&mut h.sim, &[0x80, 0x5B, 0x09, 0x00]).unwrap_err(),
        0x6A86
    );
    assert_eq!(
        apdu(&mut h.sim, &[0x80, 0x5B, 0x01, 0x01]).unwrap_err(),
        0x6A80
    );
    assert_eq!(
        apdu(&mut h.sim, &[0x80, 0x5B, 0x01, 0x00, 0x01, 0x00]).unwrap_err(),
        0x6A80
    );
    // A public key signs nothing: with no PIN a request is still refused.
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap_err(), 0x6982);
}

#[test]
fn deauth_ends_the_result_the_session_and_the_pin() {
    let mut h = Harness::new("deauth");
    let (raw, _) = digest_flow(&mut h);
    assert_eq!(raw.len(), 64);
    assert!(matches!(h.sim.ui, trusted_ui::Screen::Completed { .. }));
    // TT_DEAUTH is a host instruction that only closes.
    assert_eq!(
        apdu(&mut h.sim, &[0x80, 0x5C, 0x00, 0x00]).unwrap(),
        vec![0x90, 0x00]
    );
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap_err(), 0x6982);
    assert!(matches!(h.sim.ui, trusted_ui::Screen::Idle { .. }));
    // The log shows when the PIN stopped being valid.
    let audit = std::fs::read_to_string(h.dir.join("audit.jsonl")).unwrap();
    assert!(audit.lines().any(|line| {
        line.contains(r#""op":"auth""#) && line.contains(r#""decision":"deauthenticated""#)
    }));
    // The host can log in again.
    assert_eq!(h.verify().unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
    // From a review in progress it leaves nothing that could be approved.
    assert_eq!(h.chunk(&[7u8; 32]).unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.review().unwrap()[0], 1);
    assert!(h.sim.ui.is_review());
    assert_eq!(
        apdu(&mut h.sim, &[0x80, 0x5C, 0x00, 0x00]).unwrap(),
        vec![0x90, 0x00]
    );
    assert!(!h.sim.ui.is_review());
    assert!(h
        .console(r#"{"cmd":"approve"}"#)
        .starts_with(r#"{"event":"error""#));
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    // It takes no data and no parameters, and needs the profile selected.
    assert_eq!(
        apdu(&mut h.sim, &[0x80, 0x5C, 0x01, 0x00]).unwrap_err(),
        0x6A80
    );
    assert_eq!(
        apdu(&mut h.sim, &[0x80, 0x5C, 0x00, 0x00, 0x01, 0x00]).unwrap_err(),
        0x6A80
    );
    h.sim.card_selected = false;
    assert_eq!(
        apdu(&mut h.sim, &[0x80, 0x5C, 0x00, 0x00]).unwrap_err(),
        0x6982
    );
}

#[test]
fn audit_log_is_valid_json_on_every_line() {
    let mut h = Harness::new("auditjson");
    digest_flow(&mut h);
    let audit = std::fs::read_to_string(h.dir.join("audit.jsonl")).unwrap();
    let lines: Vec<&str> = audit.lines().collect();
    assert!(lines.len() >= 6, "a signing session leaves a trail");
    for line in &lines {
        let v: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("invalid audit line {line:?}: {e}"));
        assert!(v.get("seq").is_some());
        assert!(v.get("ts_provenance").is_some());
    }
    // The first record was written before any session: its session fields
    // are null, where a session record has numbers.
    let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(first["op"], "auth");
    assert_eq!(first["app"], serde_json::Value::Null);
    assert_eq!(first["key_id"], serde_json::Value::Null);
    assert_eq!(first["session"], serde_json::Value::Null);
    let last: serde_json::Value = serde_json::from_str(lines[lines.len() - 1]).unwrap();
    assert_eq!(last["op"], "complete");
    assert_eq!(last["key_id"], 1);
}
