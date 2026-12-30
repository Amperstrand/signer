//! The device's card, made at every boot: a P-256 key from the device's
//! generator, the record of how the key was made, and the applications
//! that need no Nostr key.
//!
//! There is no hardware in this module, so it is tested on the host like
//! the console is. The generator comes in as a [`Checked`] read over
//! whatever source the board gives it ([`WordSource`]): the firmware's
//! reads the chip's registers, a test reads a script. From there the path
//! is one, for the firmware and for the simulator alike
//! ([`SoftwareBackend::from_generator_with_pin`]):
//!
//! - eight words, each compared with the one before it, each fault
//!   recovered and counted; a generator that refuses makes no key, and the
//!   device says why it has no card to offer;
//! - the first record the device's audit writes says which generator the
//!   key came from and how many times it had been reset
//!   ([`Terminal::record_key_generation`]); every other record follows
//!   from it in the chain;
//! - the generator stays with the card, as the source of its serial
//!   numbers: the same checked read, the same count, the same refusal kept.
//!
//! What this is not: a proof that the key is good. It says that the
//! generator did not fail the two tests the reference manual of the
//! STM32F4 leaves to software, on the words it gave; a word that differs
//! from the one before it can still be predictable.
//!
//! [`Terminal::record_key_generation`]: trusted_core::Terminal::record_key_generation

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use core::cell::RefCell;

use sha2::{Digest, Sha256};
use trusted_backend::{KeyGenError, SoftwareBackend};
use trusted_ca::{build_name, CaIdentity, OID_O};
use trusted_card::{standard_terminal, Card};
use trusted_core::app::SerialSource;
use trusted_core::backend::SignBackend;
use trusted_core::clock::TrustedClock;
use trusted_core::rng::{Checked, Refusal, WordSource};

use crate::protocol::AuditTap;

/// What the review and the idle screen call the CA.
pub const CA: &str = "Device CA (software key, new at every boot)";

/// The key the device makes at every boot.
const KEY_ID: u8 = 1;
const KEY_LABEL: &str = "device-ca";

/// Serial numbers from the device's generator: the same checked read the
/// key was made through, so the same count of resets and the same refusal,
/// kept. A generator that refused makes no key and gives no serial number.
struct Serial(RefCell<Checked<Box<dyn WordSource + Send>>>);

impl SerialSource for Serial {
    fn random_64bit(&mut self) -> Result<u64, Refusal> {
        let mut generator = self.0.borrow_mut();
        let high = u64::from(generator.word()?.value);
        let low = u64::from(generator.word()?.value);
        Ok((high << 32) | low)
    }
}

/// Make the device's card.
///
/// The key is made from `generator` through the checked read; the record
/// of what the generator did is the first the card's audit writes; the
/// card's clock is `clock`, and its audit goes to `audit`, to be said on
/// the console. `pin` protects the key.
///
/// The error is the device's reason for having no card to offer, in
/// words for its console: the generator refused, and why.
pub fn device_card(
    mut generator: Checked<Box<dyn WordSource + Send>>,
    pin: &str,
    clock: Box<dyn TrustedClock + Send>,
    audit: AuditTap,
) -> Result<Card, String> {
    let (backend, report) =
        SoftwareBackend::from_generator_with_pin(KEY_ID, KEY_LABEL, &mut generator, pin).map_err(
            |why| match why {
                KeyGenError::Generator(refusal) => {
                    format!("the random generator refused: {}", refusal.reason())
                }
                KeyGenError::Backend(_) => {
                    String::from("the device key could not be made from the generator's words")
                }
            },
        )?;
    let public = backend
        .public_key(KEY_ID)
        .map_err(|_| String::from("the device key has no public half"))?;
    let mut ski = [0u8; 32];
    ski.copy_from_slice(&Sha256::digest(&public.point));
    let identity = CaIdentity {
        name_der: build_name(&[
            (OID_O, "Trusted Terminal Device CA"),
            ("2.5.4.3", "Trusted Terminal Device CA"),
        ]),
        display: CA.into(),
        key_id: KEY_ID,
        ski,
    };
    let mut terminal = standard_terminal(
        Box::new(backend),
        identity,
        None,
        clock,
        Box::new(Serial(RefCell::new(generator))),
        Box::new(audit),
    );
    // The first record of the device's audit: how its key was made. It
    // waits with the card for the first line the host sends, as every
    // record does.
    terminal.record_key_generation(KEY_ID, report);
    Card::new(terminal, CA).map_err(|_| String::from("the device's keys could not be listed"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::VecDeque;
    use alloc::vec;
    use alloc::vec::Vec;

    use trusted_core::rng::Fault;
    use trusted_ui::Screen;

    /// A clock that stands still.
    struct Clock;

    impl TrustedClock for Clock {
        fn now_ms(&self) -> u64 {
            0
        }
        fn source(&self) -> &'static str {
            "test-clock"
        }
    }

    /// A generator with a script, each line a word or a fault; past the
    /// script, words that differ from the last. It counts its resets.
    struct Scripted {
        script: VecDeque<Result<u32, Fault>>,
        resets: u32,
        last: u32,
    }

    impl Scripted {
        fn boxed(
            script: impl IntoIterator<Item = Result<u32, Fault>>,
        ) -> Box<dyn WordSource + Send> {
            Box::new(Scripted {
                script: script.into_iter().collect(),
                resets: 0,
                last: 0,
            })
        }
    }

    impl WordSource for Scripted {
        fn next_word(&mut self) -> Result<u32, Fault> {
            match self.script.pop_front() {
                Some(step) => {
                    if let Ok(word) = step {
                        self.last = word;
                    }
                    step
                }
                None => {
                    self.last += 1;
                    Ok(self.last)
                }
            }
        }
        fn recover(&mut self) {
            self.resets += 1;
        }
        fn source(&self) -> &'static str {
            "test-words"
        }
    }

    /// The device's card over a generator with `script`, with its audit
    /// going to `audit`, whether or not a card is made.
    fn device(
        script: impl IntoIterator<Item = Result<u32, Fault>>,
        audit: AuditTap,
    ) -> Result<Card, String> {
        device_card(
            Checked::new(Scripted::boxed(script)),
            "123456",
            Box::new(Clock),
            audit,
        )
    }

    /// A fresh audit tap, and the device over a generator with `script`.
    fn device_with(
        script: impl IntoIterator<Item = Result<u32, Fault>>,
    ) -> (Result<Card, String>, AuditTap) {
        let audit = AuditTap::default();
        let card = device(script, audit.clone());
        (card, audit)
    }

    /// Eight words that differ, as a healthy generator gives.
    fn healthy() -> Vec<Result<u32, Fault>> {
        (1..=8).map(Ok).collect()
    }

    /// What the audit tap holds, as JSON.
    fn said(audit: &AuditTap) -> Vec<serde_json::Value> {
        audit
            .lines()
            .iter()
            .map(|line| serde_json::from_str(line).expect("the device speaks JSON lines"))
            .collect()
    }

    /// Select the applet and verify the PIN.
    fn open(card: &mut Card) {
        assert_eq!(
            trusted_card::apdu(
                card,
                &[0x00, 0xA4, 0x04, 0x00, 0x05, 0xF0, 0x54, 0x54, 0x50, 0x01]
            )
            .unwrap(),
            [0x90, 0x00]
        );
        assert_eq!(
            trusted_card::apdu(
                card,
                &[0x80, 0x20, 0x00, 0x00, 0x08, b'1', b'2', b'3', b'4', b'5', b'6', 0xFF, 0xFF]
            )
            .unwrap(),
            [0x90, 0x00]
        );
    }

    /// Begin a request, and send its content in chunks.
    fn submit(card: &mut Card, app: u8, mech: u8, content: &[u8]) {
        let mut begin = vec![0x80, 0x50, app, mech, 0x04];
        begin.extend_from_slice(&(content.len() as u32).to_be_bytes());
        assert_eq!(trusted_card::apdu(card, &begin).unwrap()[4..], [0x90, 0x00]);
        for chunk in content.chunks(255) {
            let mut apdu = vec![0x80, 0x51, 0x00, 0x00, chunk.len() as u8];
            apdu.extend_from_slice(chunk);
            assert_eq!(trusted_card::apdu(card, &apdu).unwrap(), [0x90, 0x00]);
        }
    }

    /// The kinds of record, in order, from the lines the device said.
    fn ops(lines: &[String]) -> Vec<&str> {
        lines
            .iter()
            .map(|line| line.split("\"op\":\"").nth(1).unwrap())
            .map(|rest| rest.split('"').next().unwrap())
            .collect()
    }

    #[test]
    fn the_devices_first_record_says_how_its_key_was_made() {
        let (card, audit) = device_with(healthy());
        let mut card = card.expect("a healthy generator makes a card");
        // One record is waiting to be said, and it is the key's.
        let records = said(&audit);
        assert_eq!(records.len(), 1, "{records:?}");
        let first = &records[0];
        assert_eq!(first["seq"], 1);
        assert_eq!(first["op"], "keygen");
        assert_eq!(first["key_id"], 1);
        assert_eq!(first["decision"], "made");
        assert_eq!(first["rng_source"], "test-words");
        assert_eq!(first["rng_resets"], 0);
        assert_eq!(first["rng_test"], "passed");
        assert_eq!(first["content_fp"], serde_json::Value::Null);
        assert_eq!(first["ts_provenance"], "test-clock");
        assert_eq!(first["prev_tag"], "0".repeat(64));
        assert_eq!(first.as_object().unwrap().len(), 15);

        // A signature through the card protocol, and every record the
        // device wrote is one chain, from the key's record, to the head
        // the terminal holds.
        open(&mut card);
        submit(&mut card, 0x02, 0x02, &[0xABu8; 32]);
        assert_eq!(
            trusted_card::apdu(&mut card, &[0x80, 0x52, 0x00, 0x00]).unwrap()[0],
            1
        );
        card.approve().unwrap();
        assert_eq!(
            trusted_card::apdu(&mut card, &[0x80, 0x57, 0x00, 0x00]).unwrap(),
            [0x90, 0x00]
        );
        let lines = audit.lines();
        assert_eq!(
            ops(&lines),
            ["keygen", "auth", "begin", "review", "approve", "sign", "complete"],
            "{lines:?}"
        );
        // Every record after the first says nothing of a generator.
        for line in &lines[1..] {
            assert!(
                line.contains("\"rng_source\":null,\"rng_resets\":null,\"rng_test\":null"),
                "{line}"
            );
        }
        let refs = lines.iter().map(String::as_str).collect::<Vec<_>>();
        let head =
            trusted_core::audit::verify_chain(&refs).expect("one chain from the key's record");
        assert_eq!(head, card.terminal.audit_head());
    }

    #[test]
    fn a_reset_on_the_way_is_in_the_record() {
        let (card, audit) = device_with([
            Ok(1),
            Err(Fault::Seed),
            Ok(0),
            Ok(2),
            Ok(3),
            Ok(4),
            Ok(5),
            Ok(6),
            Ok(7),
            Ok(8),
        ]);
        card.expect("a reset is not a refusal");
        let records = said(&audit);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["op"], "keygen");
        assert_eq!(records[0]["rng_resets"], 1);
        assert_eq!(records[0]["rng_test"], "passed");
    }

    #[test]
    fn a_generator_that_repeats_a_word_makes_no_card() {
        let (card, audit) = device_with([Ok(1), Ok(2), Ok(2)]);
        let refused = card.err().expect("no card");
        assert_eq!(
            refused,
            "the random generator refused: a word repeated the one before it"
        );
        // Nothing was written about a key that was not made: the device
        // says its reason on the console, and has no card to keep records.
        assert!(audit.lines().is_empty());
    }

    #[test]
    fn a_generator_past_its_resets_makes_no_card() {
        let (card, audit) = device_with([
            Err(Fault::Clock),
            Err(Fault::Clock),
            Err(Fault::Clock),
            Err(Fault::Clock),
        ]);
        let refused = card.err().expect("no card");
        assert_eq!(
            refused,
            "the random generator refused: it reported a fault after being reset more times than allowed"
        );
        assert!(audit.lines().is_empty());
    }

    #[test]
    fn a_generator_that_refused_after_the_key_refuses_the_serial_number_and_the_certificate() {
        // The key is made of eight good words; the words after them
        // repeat, as a generator that got stuck after the key would give.
        let (card, audit) = device_with([
            Ok(1),
            Ok(2),
            Ok(3),
            Ok(4),
            Ok(5),
            Ok(6),
            Ok(7),
            Ok(8),
            Ok(9),
            Ok(9),
        ]);
        let mut card = card.expect("the key is made");
        open(&mut card);
        // A digest needs no serial number: it is reviewed.
        submit(&mut card, 0x02, 0x02, &[0xABu8; 32]);
        assert_eq!(
            trusted_card::apdu(&mut card, &[0x80, 0x52, 0x00, 0x00]).unwrap()[0],
            1
        );
        // A certificate needs one, and the generator, which refuses under
        // the request, gives none: the device's own refusal.
        let csr = include_bytes!("../../../crates/trusted-ca/fixtures/csr_good.der");
        submit(&mut card, 0x01, 0x01, csr);
        assert_eq!(
            trusted_card::apdu(&mut card, &[0x80, 0x52, 0x00, 0x00]).unwrap_err(),
            0x6985
        );
        assert!(matches!(
            &card.ui,
            Screen::Failed { code, .. } if code == "generator-refused"
        ));
        let lines = audit.lines();
        assert_eq!(ops(&lines)[0], "keygen");
        let last = lines.last().unwrap();
        assert!(last.contains("\"op\":\"fail\""), "{last}");
        assert!(last.contains("\"decision\":\"reject:generator\""), "{last}");
        // Still one chain, from the key's record.
        let refs = lines.iter().map(String::as_str).collect::<Vec<_>>();
        assert_eq!(
            trusted_core::audit::verify_chain(&refs),
            Ok(card.terminal.audit_head())
        );
    }

    #[test]
    fn the_serial_numbers_are_the_generators_words_in_pairs() {
        let mut serial = Serial(RefCell::new(Checked::new(Scripted::boxed([
            Ok(0x01020304),
            Ok(0x05060708),
        ]))));
        assert_eq!(serial.random_64bit(), Ok(0x0102030405060708));
    }
}
