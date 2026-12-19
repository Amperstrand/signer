//! The card without the simulator: a software backend, a clock that stands
//! still, and an audit log in memory. Every APDU goes through the one
//! dispatcher that the firmware uses too, and the local actions are called
//! the way a touch panel would call them.

use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use trusted_backend::{MultiBackend, SoftwareBackend};
use trusted_ca::{build_name, CaIdentity, OID_O};
use trusted_card::{apdu, standard_terminal, Card, PROFILE_AID};
use trusted_core::app::SerialSource;
use trusted_core::audit::{AuditEvent, AuditSink};
use trusted_core::backend::SignBackend;
use trusted_core::clock::TrustedClock;
use trusted_nostr::event::parse_unsigned;
use trusted_nostr::software::NostrSoftwareBackend;
use trusted_nostr::NostrPolicy;
use trusted_ui::Screen;

const PIN: &str = "123456";
/// Where the test clock stands, in milliseconds: 2023-11-14.
const NOW_MS: u64 = 1_700_000_000_000;
const PIN_APDU: [u8; 13] = [
    0x80, 0x20, 0x00, 0x00, 0x08, b'1', b'2', b'3', b'4', b'5', b'6', 0xFF, 0xFF,
];
const CSR: &[u8] = include_bytes!("../../trusted-ca/fixtures/csr_good.der");

/// A clock that does not move, so that reviews do not time out.
struct Clock;

impl TrustedClock for Clock {
    fn now_ms(&self) -> u64 {
        NOW_MS
    }
    fn source(&self) -> &'static str {
        "test-clock"
    }
}

/// Serial numbers from a counter, through a mixer, so no two are alike.
struct Serial(u64);

impl SerialSource for Serial {
    fn random_64bit(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0
    }
}

/// The audit log, as the lines the device would write.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<String>>>);

impl AuditSink for Log {
    fn record(&mut self, event: &AuditEvent) {
        self.0.lock().unwrap().push(event.to_json_line());
    }
}

impl Log {
    fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

struct Harness {
    card: Card,
    log: Log,
    nostr_pubkey: [u8; 32],
}

impl Harness {
    /// A card with the profile's four applications over two software keys,
    /// as the simulator builds it without its fixtures.
    fn new() -> Self {
        let p256 = SoftwareBackend::import_key(1, "ca-root", &[7u8; 32]).unwrap();
        let nostr = NostrSoftwareBackend::from_secret(2, &[0x42u8; 32], PIN).unwrap();
        let nostr_pubkey = nostr.public_xonly();
        let mut ski = [0u8; 32];
        ski.copy_from_slice(&Sha256::digest(p256.public_key(1).unwrap().point));
        let backend = MultiBackend::new(vec![Box::new(p256), Box::new(nostr)]);
        let identity = CaIdentity {
            name_der: build_name(&[
                (OID_O, "Trusted Terminal Test CA"),
                ("2.5.4.3", "Trusted Terminal Test CA"),
            ]),
            display: "Trusted Terminal Test CA".into(),
            key_id: 1,
            ski,
        };
        let log = Log::default();
        let terminal = standard_terminal(
            Box::new(backend),
            identity,
            NostrPolicy::default(),
            nostr_pubkey,
            Box::new(Clock),
            Box::new(Serial(1)),
            Box::new(log.clone()),
        );
        let card = Card::new(terminal, "Trusted Terminal Test CA").unwrap();
        Self {
            card,
            log,
            nostr_pubkey,
        }
    }

    fn select(&mut self) -> Result<Vec<u8>, u16> {
        let mut a = vec![0x00, 0xA4, 0x04, 0x00, 0x05];
        a.extend_from_slice(&PROFILE_AID);
        self.send(&a)
    }

    fn send(&mut self, a: &[u8]) -> Result<Vec<u8>, u16> {
        apdu(&mut self.card, a)
    }

    fn verify(&mut self) -> Result<Vec<u8>, u16> {
        self.send(&PIN_APDU)
    }

    fn open(&mut self) {
        assert_eq!(self.select().unwrap(), vec![0x90, 0x00]);
        assert_eq!(self.verify().unwrap(), vec![0x90, 0x00]);
    }

    fn begin(&mut self, app: u8, mech: u8, total: usize) -> Result<Vec<u8>, u16> {
        let mut a = vec![0x80, 0x50, app, mech, 0x04];
        a.extend_from_slice(&(total as u32).to_be_bytes());
        self.send(&a)
    }

    fn chunk(&mut self, data: &[u8]) -> Result<Vec<u8>, u16> {
        let mut a = vec![0x80, 0x51, 0x00, 0x00, data.len() as u8];
        a.extend_from_slice(data);
        self.send(&a)
    }

    fn review(&mut self) -> Result<Vec<u8>, u16> {
        self.send(&[0x80, 0x52, 0x00, 0x00])
    }

    fn commit(&mut self) -> Result<Vec<u8>, u16> {
        self.send(&[0x80, 0x57, 0x00, 0x00])
    }

    fn result_len(&mut self) -> Result<Vec<u8>, u16> {
        self.send(&[0x80, 0x58, 0x00, 0x00])
    }

    fn result_chunk(&mut self, off: usize) -> Result<Vec<u8>, u16> {
        self.send(&[0x80, 0x59, (off >> 8) as u8, (off & 0xff) as u8])
    }

    /// The local action of approving, as the touch panel makes it.
    fn approve(&mut self) {
        self.card.approve().unwrap();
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

fn digest_flow(h: &mut Harness) -> (Vec<u8>, [u8; 32]) {
    h.open();
    let digest: [u8; 32] = Sha256::digest(b"a digest").into();
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
    assert_eq!(h.chunk(&digest).unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.review().unwrap()[0], 1); // one page
    assert!(h.card.ui.is_review());
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    h.approve();
    assert!(matches!(h.card.ui, Screen::Approved { .. }));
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

fn nostr_event(pubkey: &[u8; 32], kind: u64) -> Vec<u8> {
    let pubkey_hex: String = pubkey.iter().map(|b| format!("{b:02x}")).collect();
    serde_json::to_vec(&serde_json::json!({
        "pubkey": pubkey_hex,
        "created_at": NOW_MS / 1000,
        "kind": kind,
        "tags": [["t", "signer"], ["client", "card"]],
        "content": "Hello from the card"
    }))
    .unwrap()
}

#[test]
fn digest_signing_is_bound_to_approval_and_session() {
    let mut h = Harness::new();
    let (raw, digest) = digest_flow(&mut h);
    assert!(h.card.terminal.backend().verify(1, &digest, &raw).unwrap());
    // A reset ends the session, and the result with it.
    h.card.reset();
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
    assert!(!h.card.card_selected);
    assert!(matches!(h.card.ui, Screen::Idle { .. }));
}

#[test]
fn firmware_manifest_flow_returns_der_signature() {
    let mut h = Harness::new();
    h.open();
    let manifest = firmware_manifest();
    assert_eq!(
        h.begin(0x16, 0x01, manifest.len()).unwrap()[4..],
        [0x90, 0x00]
    );
    for chunk in manifest.chunks(255) {
        assert_eq!(h.chunk(chunk).unwrap(), vec![0x90, 0x00]);
    }
    let review = h.review().unwrap();
    assert_eq!(review.last().unwrap(), &0x00);
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    h.approve();
    assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
    let sig = h.fetch_result().unwrap();
    assert!(sig.len() > 64);
    assert_eq!(sig[0], 0x30); // DER SEQUENCE
    h.card.reset();
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
}

#[test]
fn ca_flow_issues_certificate_and_rejects_early_commit() {
    let mut h = Harness::new();
    h.open();
    assert_eq!(h.begin(0x01, 0x01, CSR.len()).unwrap()[4..], [0x90, 0x00]);
    for chunk in CSR.chunks(255) {
        assert_eq!(h.chunk(chunk).unwrap(), vec![0x90, 0x00]);
    }
    let review = h.review().unwrap();
    assert_eq!(review.last().unwrap(), &0x00);
    assert_eq!(review[review.len() - 2], 0x90);
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    h.approve();
    assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
    let cert = h.fetch_result().unwrap();
    assert!(cert.len() > 100);
    assert_eq!(cert[0], 0x30); // Certificate SEQUENCE
                               // A new session cannot read the old result.
    h.verify().unwrap();
    h.begin(0x02, 0x02, 32).unwrap();
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
}

#[test]
fn nostr_flow_signs_the_event_id() {
    let mut h = Harness::new();
    h.open();
    let event = nostr_event(&h.nostr_pubkey, 1);
    assert_eq!(h.begin(0x17, 0x03, event.len()).unwrap()[4..], [0x90, 0x00]);
    for chunk in event.chunks(255) {
        assert_eq!(h.chunk(chunk).unwrap(), vec![0x90, 0x00]);
    }
    let review = h.review().unwrap();
    assert_eq!(review.last().unwrap(), &0x00);
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    h.approve();
    assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
    let sig = h.fetch_result().unwrap();
    assert_eq!(sig.len(), 64);
    let parsed = parse_unsigned(&event).unwrap();
    assert!(h
        .card
        .terminal
        .backend()
        .verify_schnorr(2, &parsed.event_id, &sig)
        .unwrap());

    // Policy rejects a kind the device is not configured to sign.
    let bad = nostr_event(&h.nostr_pubkey, 2);
    assert_eq!(h.begin(0x17, 0x03, bad.len()).unwrap()[4..], [0x90, 0x00]);
    for chunk in bad.chunks(255) {
        h.chunk(chunk).unwrap();
    }
    assert_eq!(h.review().unwrap_err(), 0x6985);
}

#[test]
fn wrong_pin_reports_remaining_tries_then_locks() {
    let mut h = Harness::new();
    assert_eq!(h.select().unwrap(), vec![0x90, 0x00]);
    let wrong = [
        0x80u8, 0x20, 0x00, 0x00, 0x08, b'0', b'0', b'0', b'0', b'0', b'0', 0xFF, 0xFF,
    ];
    assert_eq!(h.send(&wrong).unwrap_err(), 0x63C2);
    assert_eq!(h.send(&wrong).unwrap_err(), 0x63C1);
    assert_eq!(h.send(&wrong).unwrap_err(), 0x6983);
}

#[test]
fn no_instruction_from_a_host_approves_or_mangles_input() {
    let mut h = Harness::new();
    // No APPROVE APDU exists in the profile.
    assert_eq!(h.send(&[0x80, 0x54, 0x00, 0x00]).unwrap_err(), 0x6D00);
    // Malformed Lc and wrong CLA are rejected, not silently truncated.
    assert_eq!(
        h.send(&[0x80, 0x51, 0x00, 0x00, 0xFF, 0x01]).unwrap_err(),
        0x6700
    );
    assert_eq!(h.send(&[0x00, 0x51, 0x00, 0x00, 0x00]).unwrap_err(), 0x6E00);
    // Too short to be an APDU at all.
    assert_eq!(h.send(&[0x80, 0x50]).unwrap_err(), 0x6E00);
}

#[test]
fn a_local_rejection_or_cancellation_never_signs() {
    let mut h = Harness::new();
    h.open();
    let digest = [9u8; 32];
    h.begin(0x02, 0x02, 32).unwrap();
    h.chunk(&digest).unwrap();
    h.review().unwrap();
    h.card.reject().unwrap();
    assert!(matches!(h.card.ui, Screen::Rejected { .. }));
    assert_eq!(h.commit().unwrap_err(), 0x6985);
    // A rejected request cannot be approved afterwards.
    assert!(h.card.approve().is_err());

    h.open();
    h.begin(0x02, 0x02, 32).unwrap();
    h.chunk(&digest).unwrap();
    h.review().unwrap();
    h.card.cancel().unwrap();
    assert!(matches!(h.card.ui, Screen::Cancelled));
    assert_eq!(h.commit().unwrap_err(), 0x6985);
    assert!(h.card.approve().is_err());

    // The log holds no signing operation for any of it.
    assert!(
        h.log
            .lines()
            .iter()
            .all(|line| !line.contains("\"op\":\"sign\"")),
        "{:?}",
        h.log.lines()
    );
}

#[test]
fn public_keys_are_read_without_the_pin() {
    let mut h = Harness::new();
    // Before SELECT the profile is not active.
    assert_eq!(h.send(&[0x80, 0x5B, 0x01, 0x00]).unwrap_err(), 0x6982);
    assert_eq!(h.select().unwrap(), vec![0x90, 0x00]);
    // Key 1 is the P-256 CA key: algorithm 01 and its 65-byte point, with
    // no PIN ever sent.
    let r = h.send(&[0x80, 0x5B, 0x01, 0x00]).unwrap();
    assert_eq!(r[0], 0x01);
    assert_eq!(r.len(), 1 + 65 + 2);
    assert_eq!(r[r.len() - 2..], [0x90, 0x00]);
    let pk = h.card.terminal.backend().public_key(1).unwrap();
    assert_eq!(r[1], 0x04);
    assert_eq!(r[1..1 + 65], pk.point[..]);
    // Key 2 is the Nostr key: algorithm 02 and its 32-byte x-only
    // coordinate.
    let r = h.send(&[0x80, 0x5B, 0x02, 0x00]).unwrap();
    assert_eq!(r[0], 0x02);
    assert_eq!(r.len(), 1 + 32 + 2);
    assert_eq!(r[1..33], h.nostr_pubkey[..]);
    // An unknown key, data, or any other P2 is refused.
    assert_eq!(h.send(&[0x80, 0x5B, 0x09, 0x00]).unwrap_err(), 0x6A86);
    assert_eq!(h.send(&[0x80, 0x5B, 0x01, 0x01]).unwrap_err(), 0x6A80);
    assert_eq!(
        h.send(&[0x80, 0x5B, 0x01, 0x00, 0x01, 0x00]).unwrap_err(),
        0x6A80
    );
    // A public key signs nothing: with no PIN a request is still refused.
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap_err(), 0x6982);
}

#[test]
fn deauth_ends_the_result_the_session_and_the_pin() {
    let mut h = Harness::new();
    let (raw, _) = digest_flow(&mut h);
    assert_eq!(raw.len(), 64);
    assert!(matches!(h.card.ui, Screen::Completed { .. }));
    // TT_DEAUTH is a host instruction that only closes.
    assert_eq!(h.send(&[0x80, 0x5C, 0x00, 0x00]).unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.result_len().unwrap_err(), 0x6985);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap_err(), 0x6982);
    assert!(matches!(h.card.ui, Screen::Idle { .. }));
    // The log shows when the PIN stopped being valid.
    assert!(h
        .log
        .lines()
        .iter()
        .any(|line| line.contains(r#""op":"auth""#)
            && line.contains(r#""decision":"deauthenticated""#)));
    // The host can log in again.
    assert_eq!(h.verify().unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.begin(0x02, 0x02, 32).unwrap()[4..], [0x90, 0x00]);
    // From a review in progress it leaves nothing that could be approved.
    assert_eq!(h.chunk(&[7u8; 32]).unwrap(), vec![0x90, 0x00]);
    assert_eq!(h.review().unwrap()[0], 1);
    assert!(h.card.ui.is_review());
    h.send(&[0x80, 0x5C, 0x00, 0x00]).unwrap();
    assert!(!h.card.ui.is_review());
    assert!(h.card.approve().is_err());
    assert_eq!(h.commit().unwrap_err(), 0x6982);
    // It takes no data and no parameters, and needs the profile selected.
    assert_eq!(h.send(&[0x80, 0x5C, 0x01, 0x00]).unwrap_err(), 0x6A80);
    assert_eq!(
        h.send(&[0x80, 0x5C, 0x00, 0x00, 0x01, 0x00]).unwrap_err(),
        0x6A80
    );
    h.card.card_selected = false;
    assert_eq!(h.send(&[0x80, 0x5C, 0x00, 0x00]).unwrap_err(), 0x6982);
}

#[test]
fn the_audit_log_is_valid_json_on_every_line() {
    let mut h = Harness::new();
    digest_flow(&mut h);
    let lines = h.log.lines();
    assert!(lines.len() >= 6, "a signing session leaves a trail");
    for line in &lines {
        let v: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("invalid audit line {line:?}: {e}"));
        assert!(v.get("seq").is_some());
        assert_eq!(v["ts_provenance"], "test-clock");
    }
    // The first record was written before any session: its session fields
    // are null, where a session record has numbers.
    let first: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(first["op"], "auth");
    assert_eq!(first["app"], serde_json::Value::Null);
    assert_eq!(first["key_id"], serde_json::Value::Null);
    assert_eq!(first["session"], serde_json::Value::Null);
    let last: serde_json::Value = serde_json::from_str(&lines[lines.len() - 1]).unwrap();
    assert_eq!(last["op"], "complete");
    assert_eq!(last["key_id"], 1);
}

#[test]
fn automatic_approval_exists_only_when_it_is_built_in() {
    let mut h = Harness::new();
    // This crate is built with the feature for the simulator's sake, and the
    // switch is off until it is set.
    h.card.set_auto_approve(false);
    h.open();
    h.begin(0x02, 0x02, 32).unwrap();
    h.chunk(&[1u8; 32]).unwrap();
    h.review().unwrap();
    assert_eq!(h.commit().unwrap_err(), 0x6982, "approved by default");

    h.card.set_auto_approve(true);
    h.open();
    h.begin(0x02, 0x02, 32).unwrap();
    h.chunk(&[2u8; 32]).unwrap();
    h.review().unwrap();
    assert_eq!(h.commit().unwrap(), vec![0x90, 0x00]);
}

#[test]
fn the_display_opens_on_its_first_page_and_does_not_follow_the_host() {
    let mut h = Harness::new();
    h.open();
    // Enough fields for the host to read two pages, and for the display to
    // need more than one: eight tags, the most the default policy allows.
    let mut tags: Vec<serde_json::Value> = Vec::new();
    for i in 0..8 {
        tags.push(serde_json::json!(["e", &format!("{i:060x}")]));
    }
    let event = serde_json::to_vec(&serde_json::json!({
        "pubkey": h.nostr_pubkey.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "created_at": NOW_MS / 1000,
        "kind": 1,
        "tags": tags,
        "content": "Turning the pages is the user's to do."
    }))
    .unwrap();
    h.begin(0x17, 0x03, event.len()).unwrap();
    for chunk in event.chunks(255) {
        h.chunk(chunk).unwrap();
    }
    let first = h.review().unwrap();
    assert_eq!(first[0], 2, "the host reads two pages");
    assert_eq!(h.card.ui.page(), 0, "a review opens on its first page");

    // The user turns to the next page.
    let pages = trusted_display::layout(&h.card.ui).len();
    assert!(pages >= 2, "{pages} display pages");
    h.card.next_page(pages);
    assert_eq!(h.card.ui.page(), 1);

    // The host reads the first page again: the user stays where they are.
    h.send(&[0x80, 0x52, 0x00, 0x00]).unwrap();
    assert_eq!(h.card.ui.page(), 1);
    // Nor does the host's last page pull the user to the end.
    h.send(&[0x80, 0x52, 0x01, 0x00]).unwrap();
    assert_eq!(h.card.ui.page(), 1);

    // A new request opens on its first page again.
    h.open();
    h.begin(0x02, 0x02, 32).unwrap();
    h.chunk(&[5u8; 32]).unwrap();
    h.review().unwrap();
    assert_eq!(h.card.ui.page(), 0);
}
