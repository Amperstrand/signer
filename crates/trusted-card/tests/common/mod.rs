//! The card's test harness, shared by its test files: a software backend, a
//! clock that stands still until a test moves it, and an audit log in memory. Every APDU goes
//! through the one dispatcher that the firmware uses too, and the local
//! actions are called the way a touch panel would call them.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use trusted_backend::{MultiBackend, SoftwareBackend};
use trusted_ca::{build_name, CaIdentity, OID_O};
use trusted_card::{apdu, standard_terminal, Card, PROFILE_AID};
use trusted_core::app::SerialSource;
use trusted_core::audit::{AuditEvent, AuditSink};
use trusted_core::backend::SignBackend;
use trusted_core::clock::TrustedClock;
use trusted_nostr::software::NostrSoftwareBackend;
use trusted_nostr::NostrPolicy;
use trusted_ui::Screen;

pub const PIN: &str = "123456";
/// Where the test clock stands, in milliseconds: 2023-11-14.
pub const NOW_MS: u64 = 1_700_000_000_000;
pub const PIN_APDU: [u8; 13] = [
    0x80, 0x20, 0x00, 0x00, 0x08, b'1', b'2', b'3', b'4', b'5', b'6', 0xFF, 0xFF,
];
pub const CSR: &[u8] = include_bytes!("../../../trusted-ca/fixtures/csr_good.der");

/// The card's clock, where a test leaves it: it stands at `NOW_MS` until
/// the test lets time pass, so that reviews do not time out on their own.
pub struct Clock(Arc<AtomicU64>);

impl TrustedClock for Clock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn source(&self) -> &'static str {
        "test-clock"
    }
}

/// Serial numbers from a counter, through a mixer, so no two are alike.
pub struct Serial(u64);

impl SerialSource for Serial {
    fn random_64bit(&mut self) -> Result<u64, trusted_core::rng::Refusal> {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        Ok(self.0)
    }
}

/// The audit log, as the lines the device would write.
#[derive(Clone, Default)]
pub struct Log(pub Arc<Mutex<Vec<String>>>);

impl AuditSink for Log {
    fn record(&mut self, event: &AuditEvent) {
        self.0.lock().unwrap().push(event.to_json_line());
    }
}

impl Log {
    pub fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }

    /// Take every line written so far, leaving none behind: a soak counts
    /// what it has taken.
    pub fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

pub struct Harness {
    pub card: Card,
    pub log: Log,
    pub nostr_pubkey: [u8; 32],
    /// The card's clock, in milliseconds.
    pub clock: Arc<AtomicU64>,
}

impl Harness {
    /// A card with the profile's four applications over two software keys,
    /// as the simulator builds it without its fixtures.
    pub fn new() -> Self {
        Self::with_serial(Box::new(Serial(1)))
    }

    /// The same card, with a source of serial numbers of the test's choosing.
    pub fn with_serial(serial: Box<dyn SerialSource + Send>) -> Self {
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
        let clock = Arc::new(AtomicU64::new(NOW_MS));
        let terminal = standard_terminal(
            Box::new(backend),
            identity,
            Some((NostrPolicy::default(), nostr_pubkey)),
            Box::new(Clock(Arc::clone(&clock))),
            serial,
            Box::new(log.clone()),
        );
        let card = Card::new(terminal, "Trusted Terminal Test CA").unwrap();
        Self {
            card,
            log,
            nostr_pubkey,
            clock,
        }
    }

    /// Let `ms` pass on the card's clock, as a device's clock would.
    pub fn time_passes(&self, ms: u64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    pub fn select(&mut self) -> Result<Vec<u8>, u16> {
        let mut a = vec![0x00, 0xA4, 0x04, 0x00, 0x05];
        a.extend_from_slice(&PROFILE_AID);
        self.send(&a)
    }

    pub fn send(&mut self, a: &[u8]) -> Result<Vec<u8>, u16> {
        apdu(&mut self.card, a)
    }

    pub fn verify(&mut self) -> Result<Vec<u8>, u16> {
        self.send(&PIN_APDU)
    }

    pub fn open(&mut self) {
        assert_eq!(self.select().unwrap(), vec![0x90, 0x00]);
        assert_eq!(self.verify().unwrap(), vec![0x90, 0x00]);
    }

    pub fn begin(&mut self, app: u8, mech: u8, total: usize) -> Result<Vec<u8>, u16> {
        let mut a = vec![0x80, 0x50, app, mech, 0x04];
        a.extend_from_slice(&(total as u32).to_be_bytes());
        self.send(&a)
    }

    pub fn chunk(&mut self, data: &[u8]) -> Result<Vec<u8>, u16> {
        let mut a = vec![0x80, 0x51, 0x00, 0x00, data.len() as u8];
        a.extend_from_slice(data);
        self.send(&a)
    }

    pub fn review(&mut self) -> Result<Vec<u8>, u16> {
        self.send(&[0x80, 0x52, 0x00, 0x00])
    }

    pub fn commit(&mut self) -> Result<Vec<u8>, u16> {
        self.send(&[0x80, 0x57, 0x00, 0x00])
    }

    pub fn result_len(&mut self) -> Result<Vec<u8>, u16> {
        self.send(&[0x80, 0x58, 0x00, 0x00])
    }

    pub fn result_chunk(&mut self, off: usize) -> Result<Vec<u8>, u16> {
        self.send(&[0x80, 0x59, (off >> 8) as u8, (off & 0xff) as u8])
    }

    /// The local action of approving, as the touch panel makes it.
    pub fn approve(&mut self) {
        self.card.approve().unwrap();
    }

    pub fn fetch_result(&mut self) -> Option<Vec<u8>> {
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

pub fn digest_flow(h: &mut Harness) -> (Vec<u8>, [u8; 32]) {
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

pub fn firmware_manifest() -> Vec<u8> {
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

pub fn nostr_event(pubkey: &[u8; 32], kind: u64) -> Vec<u8> {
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
