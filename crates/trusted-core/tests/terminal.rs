//! Terminal state-machine integration tests. The backend here is a local
//! test double; the real backends are tested in `trusted-backend`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use trusted_core::app::{DigestApplication, SerialSource};
use trusted_core::audit::{self, AuditEvent, AuditSink, RingAudit};
use trusted_core::authz::SessionState;
use trusted_core::backend::{
    AuthState, KeyAlg, KeyDescriptor, KeyOrigin, PublicKeyInfo, SignBackend,
};
use trusted_core::clock::TrustedClock;
use trusted_core::error::{BackendError, TerminalError};
use trusted_core::Terminal;

struct SeqSource(u64);

impl SerialSource for SeqSource {
    fn random_64bit(&mut self) -> Result<u64, trusted_core::rng::Refusal> {
        self.0 += 1;
        Ok(self.0)
    }
}

struct TestClock(Arc<AtomicU64>);

impl TrustedClock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn source(&self) -> &'static str {
        "test-atomic"
    }
}

#[derive(Default)]
struct TestBackend {
    pin_verified: bool,
    tries_left: u8,
    signed: Vec<[u8; 32]>,
    fail_sign: bool,
    fail_public_key: bool,
    fail_verify: bool,
}

impl TestBackend {
    fn new() -> Self {
        Self {
            pin_verified: false,
            tries_left: 3,
            signed: Vec::new(),
            fail_sign: false,
            fail_public_key: false,
            fail_verify: false,
        }
    }
}

impl SignBackend for TestBackend {
    fn discover(&self) -> Result<Vec<KeyDescriptor>, BackendError> {
        Ok(vec![KeyDescriptor {
            key_id: 1,
            algorithm: KeyAlg::EcP256,
            capabilities: trusted_core::backend::capability::SIGN,
            origin: KeyOrigin::Software,
            label: "test".into(),
        }])
    }

    fn public_key(&self, key_id: u8) -> Result<PublicKeyInfo, BackendError> {
        if key_id != 1 {
            return Err(BackendError::UnknownKey(key_id));
        }
        if self.fail_public_key {
            return Err(BackendError::OperationFailed("public key unavailable"));
        }
        Ok(PublicKeyInfo {
            algorithm: KeyAlg::EcP256,
            point: vec![0x04; 65],
            fingerprint_sha256: [0x11; 32],
        })
    }

    fn auth_state(&self, key_id: u8) -> Result<AuthState, BackendError> {
        if key_id != 1 {
            return Err(BackendError::UnknownKey(key_id));
        }
        if self.pin_verified {
            Ok(AuthState::Verified)
        } else if self.tries_left == 0 {
            Ok(AuthState::Locked)
        } else {
            Ok(AuthState::NeedsPin)
        }
    }

    fn verify_pin(&mut self, key_id: u8, pin: &[u8]) -> Result<(), BackendError> {
        if key_id != 1 {
            return Err(BackendError::UnknownKey(key_id));
        }
        if self.tries_left == 0 {
            return Err(BackendError::PinLocked);
        }
        if pin == b"123456" {
            self.pin_verified = true;
            self.tries_left = 3;
            Ok(())
        } else {
            self.tries_left -= 1;
            if self.tries_left == 0 {
                Err(BackendError::PinLocked)
            } else {
                Err(BackendError::PinWrong {
                    tries_left: self.tries_left,
                })
            }
        }
    }

    fn sign(&mut self, key_id: u8, digest: &[u8]) -> Result<Vec<u8>, BackendError> {
        if key_id != 1 {
            return Err(BackendError::UnknownKey(key_id));
        }
        if !self.pin_verified {
            return Err(BackendError::AuthRequired);
        }
        if digest.len() != 32 {
            return Err(BackendError::OperationFailed("digest length"));
        }
        let mut d = [0u8; 32];
        d.copy_from_slice(digest);
        self.signed.push(d);
        if self.fail_sign {
            return Err(BackendError::OperationFailed("injected"));
        }
        Ok(vec![digest[0]; 64])
    }

    fn verify(&self, _key_id: u8, digest: &[u8], sig: &[u8]) -> Result<bool, BackendError> {
        if self.fail_verify {
            return Err(BackendError::OperationFailed("verify unavailable"));
        }
        Ok(sig.len() == 64 && sig.iter().all(|&b| b == digest[0]))
    }

    fn cancel(&mut self, _op: u32) -> Result<(), BackendError> {
        Ok(())
    }

    fn deauthenticate(&mut self) {
        self.pin_verified = false;
    }
}

fn terminal_with(backend: TestBackend) -> (Terminal, Arc<AtomicU64>) {
    let clock = Arc::new(AtomicU64::new(1_000));
    let t = Terminal::new(
        vec![Box::new(DigestApplication)],
        Box::new(backend),
        Box::new(TestClock(Arc::clone(&clock))),
        Box::new(SeqSource(0)),
        Box::new(RingAudit::new(32)),
    );
    (t, clock)
}

fn terminal() -> (Terminal, Arc<AtomicU64>) {
    terminal_with(TestBackend::new())
}

fn digest() -> Vec<u8> {
    vec![0xAB; 32]
}

/// A sink that keeps the lines the terminal writes, as a file would.
#[derive(Clone, Default)]
struct LineLog(Arc<std::sync::Mutex<Vec<String>>>);

impl AuditSink for LineLog {
    fn record(&mut self, event: &AuditEvent) {
        self.0.lock().unwrap().push(event.to_json_line());
    }
}

#[test]
fn every_record_carries_the_tag_of_the_one_before_it() {
    let log = LineLog::default();
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut t = Terminal::new(
        vec![Box::new(DigestApplication)],
        Box::new(TestBackend::new()),
        Box::new(TestClock(Arc::clone(&clock))),
        Box::new(SeqSource(0)),
        Box::new(log.clone()),
    );
    // Nothing written: the head is zero, and no lines say otherwise.
    assert_eq!(t.audit_head(), audit::GENESIS_TAG);
    assert!(log.0.lock().unwrap().is_empty());

    // A wrong PIN, a signature and a refusal: refusals are links too.
    assert!(t.verify_pin(b"wrong").is_err());
    t.verify_pin(b"123456").unwrap();
    t.begin(0x02, 1, 0x02, 32).unwrap();
    t.chunk(&digest()).unwrap();
    t.review().unwrap();
    t.approve().unwrap();
    t.sign_and_result().unwrap();
    t.cleanup();
    t.verify_pin(b"123456").unwrap();
    t.begin(0x02, 1, 0x02, 32).unwrap();
    t.chunk(&digest()).unwrap();
    t.review().unwrap();
    t.reject("user-rejected").unwrap();
    t.deauthenticate();

    let lines = log.0.lock().unwrap().clone();
    let refs = lines.iter().map(String::as_str).collect::<Vec<_>>();
    // The first record says zero before it.
    let first: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(first["prev_tag"], "0".repeat(64));
    // Every record follows from the one before it, and the log verifies
    // to the terminal's own head: that is the tag an auditor keeps.
    let head = audit::verify_chain(&refs).expect("the terminal's records form one chain");
    assert_eq!(head, t.audit_head());
    assert_ne!(head, audit::GENESIS_TAG);

    // Each record says the tag of the line before it, which is the tag
    // over that whole line.
    for pair in lines.windows(2) {
        let before = audit::chain_tag(&prev_tag_of(&pair[0]), &pair[0]);
        assert_eq!(prev_tag_of(&pair[1]), before);
    }
    // A record changed on the way to the auditor is found, at the line
    // after it; one cut from the end is not: the head tag is what tells.
    // ...the wrong PIN, said afterwards to have been the right one.
    let mut changed = lines.clone();
    assert!(changed[0].contains("\"pin-wrong\""));
    changed[0] = changed[0].replace("\"pin-wrong\"", "\"pin-ok\"");
    let changed = changed.iter().map(String::as_str).collect::<Vec<_>>();
    assert_eq!(
        audit::verify_chain(&changed),
        Err(audit::ChainBreak::Link(1))
    );
    assert_ne!(audit::verify_chain(&refs[..refs.len() - 1]), Ok(head));
}

#[test]
fn the_first_record_a_device_writes_says_how_its_key_was_made() {
    use trusted_core::rng::GeneratorReport;

    let log = LineLog::default();
    let clock = Arc::new(AtomicU64::new(1_000));
    let mut t = Terminal::new(
        vec![Box::new(DigestApplication)],
        Box::new(TestBackend::new()),
        Box::new(TestClock(Arc::clone(&clock))),
        Box::new(SeqSource(0)),
        Box::new(log.clone()),
    );
    // Nothing is written until the device says what it made its key from.
    assert_eq!(t.audit_head(), audit::GENESIS_TAG);
    assert!(log.0.lock().unwrap().is_empty());

    // A device that made its key from a generator that was reset once on
    // the way, then a login and a signature as usual.
    t.record_key_generation(
        1,
        GeneratorReport {
            source: "test-words",
            resets: 1,
        },
    );
    t.verify_pin(b"123456").unwrap();
    t.begin(0x02, 1, 0x02, 32).unwrap();
    t.chunk(&digest()).unwrap();
    t.review().unwrap();
    t.approve().unwrap();
    t.sign_and_result().unwrap();
    t.deauthenticate();

    let lines = log.0.lock().unwrap().clone();
    let first: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    assert_eq!(first["seq"], 1);
    assert_eq!(first["op"], "keygen");
    assert_eq!(first["key_id"], 1);
    assert_eq!(first["decision"], "made");
    assert_eq!(first["rng_source"], "test-words");
    assert_eq!(first["rng_resets"], 1);
    assert_eq!(first["rng_test"], "passed");
    // Nothing of the key, and no session: the record is the device's.
    assert_eq!(first["content_fp"], serde_json::Value::Null);
    assert_eq!(first["session"], serde_json::Value::Null);
    assert_eq!(first["ts_provenance"], "test-atomic");
    assert_eq!(first["prev_tag"], "0".repeat(64));
    // Every record after it says nothing of a generator.
    for line in &lines[1..] {
        let record: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_ne!(record["op"], "keygen", "{line}");
        for field in ["rng_source", "rng_resets", "rng_test"] {
            assert_eq!(record[field], serde_json::Value::Null, "{line}");
        }
    }
    // The whole log is one chain, from the key's record, to the terminal's
    // head; and without that first record it is not a chain from its start.
    let refs = lines.iter().map(String::as_str).collect::<Vec<_>>();
    let head = audit::verify_chain(&refs).expect("one chain from the key's record");
    assert_eq!(head, t.audit_head());
    assert_eq!(
        audit::verify_chain(&refs[1..]),
        Err(audit::ChainBreak::Link(0))
    );
}

/// The tag a record says comes before it, read as a reader without the
/// terminal's own reader: the last field, in hexadecimal.
fn prev_tag_of(line: &str) -> [u8; 32] {
    let value: serde_json::Value = serde_json::from_str(line).unwrap();
    let text = value["prev_tag"].as_str().unwrap();
    let mut tag = [0u8; 32];
    for (i, byte) in tag.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
    }
    tag
}

#[test]
fn pin_can_be_verified_before_a_session_and_full_digest_flow() {
    let (mut t, _clock) = terminal();
    assert_eq!(t.verify_pin(b"123456").unwrap(), ());
    let id = t.begin(0x02, 1, 0x02, 32).unwrap();
    assert_eq!(t.active_session(), Some(id));
    t.chunk(&digest()).unwrap();
    t.review().unwrap();
    assert_eq!(t.session_state(), Some(SessionState::Reviewing));
    assert!(matches!(t.sign(), Err(TerminalError::NotApproved)));
    t.approve().unwrap();
    let out = t.sign_and_result().unwrap();
    assert_eq!(out, vec![0xAB; 64]);
    assert_eq!(t.session_state(), Some(SessionState::Completed));
}

#[test]
fn wrong_pin_locks_after_three_tries() {
    let (mut t, _clock) = terminal();
    for i in 0..3 {
        let r = t.verify_pin(b"000000");
        if i < 2 {
            assert!(matches!(r, Err(TerminalError::PinWrong { .. })));
        } else {
            assert!(matches!(r, Err(TerminalError::PinLocked)));
        }
    }
    assert!(matches!(
        t.verify_pin(b"123456"),
        Err(TerminalError::PinLocked)
    ));
}

#[test]
fn reject_and_cancel_are_terminal_and_never_sign() {
    let (mut t, _clock) = terminal();
    t.verify_pin(b"123456").unwrap();
    t.begin(0x02, 1, 0x02, 32).unwrap();
    t.chunk(&digest()).unwrap();
    t.review().unwrap();
    t.reject("test").unwrap();
    assert!(matches!(t.sign(), Err(TerminalError::NotApproved)));
    assert!(t.reject("again").is_err());

    let (mut t, _clock) = terminal();
    t.verify_pin(b"123456").unwrap();
    t.begin(0x02, 1, 0x02, 32).unwrap();
    t.chunk(&digest()).unwrap();
    t.review().unwrap();
    t.cancel().unwrap();
    assert!(matches!(t.sign(), Err(TerminalError::NotApproved)));
    assert!(t.cancel().is_err());
}

#[test]
fn cleanup_deauthenticates_and_clears_the_session() {
    let (mut t, _clock) = terminal();
    t.verify_pin(b"123456").unwrap();
    t.begin(0x02, 1, 0x02, 32).unwrap();
    t.cleanup();
    assert_eq!(t.active_session(), None);
    // The backend's PIN state must not survive cleanup.
    assert!(matches!(t.approve(), Err(TerminalError::NoSession)));
    t.begin(0x02, 1, 0x02, 32).unwrap();
    t.chunk(&digest()).unwrap();
    t.review().unwrap();
    assert!(matches!(t.approve(), Err(TerminalError::PinRequired)));
}

#[test]
fn timeout_wipes_session_and_deauthenticates() {
    let (mut t, clock) = terminal();
    t.verify_pin(b"123456").unwrap();
    t.begin(0x02, 1, 0x02, 32).unwrap();
    t.chunk(&digest()).unwrap();
    clock.store(
        1_000 + trusted_core::authz::SESSION_TIMEOUT_MS + 1,
        Ordering::SeqCst,
    );
    assert!(matches!(t.review(), Err(TerminalError::Timeout)));
    assert_eq!(t.active_session(), None);
    assert!(matches!(t.verify_pin(b"123456"), Ok(()))); // a fresh PIN is allowed
}

#[test]
fn review_fails_closed_when_public_key_is_unavailable() {
    let (mut t, _clock) = terminal_with(TestBackend {
        fail_public_key: true,
        ..TestBackend::new()
    });
    t.verify_pin(b"123456").unwrap();
    t.begin(0x02, 1, 0x02, 32).unwrap();
    t.chunk(&digest()).unwrap();
    assert!(matches!(t.review(), Err(TerminalError::Backend(_))));
    assert_eq!(
        t.session_state(),
        Some(SessionState::Failed("public-key-unavailable"))
    );
}

#[test]
fn sign_fails_closed_when_self_verify_errors() {
    let (mut t, _clock) = terminal_with(TestBackend {
        fail_verify: true,
        ..TestBackend::new()
    });
    t.verify_pin(b"123456").unwrap();
    t.begin(0x02, 1, 0x02, 32).unwrap();
    t.chunk(&digest()).unwrap();
    t.review().unwrap();
    t.approve().unwrap();
    assert!(matches!(
        t.sign_and_result(),
        Err(TerminalError::Backend(_))
    ));
    assert_eq!(
        t.session_state(),
        Some(SessionState::Failed("self-verify-error"))
    );
}

#[test]
fn backend_failure_leaves_no_result() {
    let (mut t, _clock) = terminal_with(TestBackend {
        fail_sign: true,
        ..TestBackend::new()
    });
    t.verify_pin(b"123456").unwrap();
    t.begin(0x02, 1, 0x02, 32).unwrap();
    t.chunk(&digest()).unwrap();
    t.review().unwrap();
    t.approve().unwrap();
    assert!(matches!(
        t.sign_and_result(),
        Err(TerminalError::Backend(_))
    ));
    assert_eq!(
        t.session_state(),
        Some(SessionState::Failed("backend-error"))
    );
    assert!(matches!(t.result(), Err(TerminalError::BadState(_))));
}

/// A login, and nothing else: no session, the clock the test moves.
fn idle_login() -> (Terminal, Arc<AtomicU64>, LineLog) {
    let log = LineLog::default();
    let clock = Arc::new(AtomicU64::new(1_000));
    let t = Terminal::new(
        vec![Box::new(DigestApplication)],
        Box::new(TestBackend::new()),
        Box::new(TestClock(Arc::clone(&clock))),
        Box::new(SeqSource(0)),
        Box::new(log.clone()),
    );
    (t, clock, log)
}

fn past(clock: &AtomicU64, ms: u64) {
    clock.store(1_000 + ms, Ordering::SeqCst);
}

#[test]
fn an_idle_login_ends_and_takes_the_pin() {
    use trusted_core::authz::IDLE_TIMEOUT_MS;
    let (mut t, clock, log) = idle_login();
    t.verify_pin(b"123456").unwrap();

    // To the last moment of the bound the login holds.
    past(&clock, IDLE_TIMEOUT_MS);
    assert!(!t.check_idle());
    assert_eq!(t.backend().auth_state(1).unwrap(), AuthState::Verified);

    // Beyond it, with nothing heard from the host: the login is over, one
    // record says why, and it ends once.
    past(&clock, IDLE_TIMEOUT_MS + 1);
    assert!(t.check_idle());
    assert_eq!(t.backend().auth_state(1).unwrap(), AuthState::NeedsPin);
    let lines = log.0.lock().unwrap().clone();
    assert_eq!(lines.len(), 2, "{lines:?}");
    let last: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
    assert_eq!(last["op"], "expire");
    assert_eq!(last["decision"], "idle");
    assert_eq!(last["session"], serde_json::Value::Null);
    assert_eq!(last["key_id"], serde_json::Value::Null);
    assert!(!t.check_idle());
    assert_eq!(log.0.lock().unwrap().len(), 2, "nothing more is written");

    // The PIN given again opens a new login, and its bound counts from there.
    past(&clock, 10 * IDLE_TIMEOUT_MS);
    t.verify_pin(b"123456").unwrap();
    past(&clock, 11 * IDLE_TIMEOUT_MS);
    assert!(!t.check_idle());
}

#[test]
fn anything_the_host_sends_starts_the_idle_bound_again() {
    use trusted_core::authz::IDLE_TIMEOUT_MS;
    let (mut t, clock, _log) = idle_login();
    t.verify_pin(b"123456").unwrap();

    // Halfway through the bound the host sends an APDU, and nothing after.
    past(&clock, IDLE_TIMEOUT_MS / 2);
    t.host_activity();
    past(&clock, IDLE_TIMEOUT_MS);
    assert!(
        !t.check_idle(),
        "half a bound since the host was last heard"
    );
    past(&clock, IDLE_TIMEOUT_MS / 2 + IDLE_TIMEOUT_MS + 1);
    assert!(t.check_idle());
}

#[test]
fn an_open_session_is_governed_by_the_session_timeout_not_the_idle_bound() {
    use trusted_core::authz::{IDLE_TIMEOUT_MS, SESSION_TIMEOUT_MS};
    let (mut t, clock, log) = idle_login();
    t.verify_pin(b"123456").unwrap();
    t.begin(0x02, 1, 0x02, 32).unwrap();
    t.chunk(&digest()).unwrap();
    t.review().unwrap();

    // Past the idle bound with the review waiting: the idle check leaves
    // it alone, and nothing can be approved or signed by it.
    past(&clock, IDLE_TIMEOUT_MS + 1);
    assert!(!t.check_idle());
    assert_eq!(t.session_state(), Some(SessionState::Reviewing));
    assert_eq!(t.backend().auth_state(1).unwrap(), AuthState::Verified);

    // The session's own bound ends it, and takes the PIN with it.
    past(&clock, SESSION_TIMEOUT_MS + 1);
    assert!(matches!(t.check_timeout(), Err(TerminalError::Timeout)));
    assert_eq!(t.active_session(), None);
    assert_eq!(t.backend().auth_state(1).unwrap(), AuthState::NeedsPin);
    assert!(matches!(t.approve(), Err(TerminalError::NoSession)));
    assert!(!t.check_idle(), "the login is already over");
    let lines = log.0.lock().unwrap().clone();
    let last: serde_json::Value = serde_json::from_str(lines.last().unwrap()).unwrap();
    assert_eq!(
        (last["op"].clone(), last["decision"].clone()),
        (serde_json::json!("expire"), serde_json::json!("timeout"))
    );
}

#[test]
fn a_logout_ends_the_idle_bound_with_the_login() {
    use trusted_core::authz::IDLE_TIMEOUT_MS;
    let (mut t, clock, log) = idle_login();
    t.verify_pin(b"123456").unwrap();
    t.deauthenticate();
    past(&clock, IDLE_TIMEOUT_MS + 1);
    assert!(!t.check_idle());
    assert_eq!(
        log.0.lock().unwrap().len(),
        2,
        "the PIN's record and the logout's"
    );

    // A login that was never made has no bound to run.
    let (mut t2, clock2, log2) = idle_login();
    past(&clock2, IDLE_TIMEOUT_MS + 1);
    assert!(!t2.check_idle());
    assert!(log2.0.lock().unwrap().is_empty());
}
