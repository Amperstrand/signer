//! Software backend: real ECDSA P-256 with host-resident keys.
//!
//! TRUST NOTE: keys here are plain host scalars. They are extractable by
//! construction; this backend exists for development and for the OpenSSL
//! cross-verification demo. Never present it as hardware-backed.
//!
//! A key can be made from a generator here ([`SoftwareBackend::from_generator_with_pin`]):
//! the firmware and the simulator make their device key that way, through
//! the checked read of `trusted_core::rng`, so that both walk the same
//! code path from the generator to the key. Where the words come from is
//! the source's business; a software key made from the chip's generator is
//! still a software key.

use alloc::string::String;
use alloc::vec::Vec;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use trusted_core::backend::{
    capability, AuthState, KeyAlg, KeyDescriptor, KeyOrigin, PublicKeyInfo, SignBackend,
};
use trusted_core::error::BackendError;
use trusted_core::rng::{Checked, GeneratorReport, Refusal, WordSource};
use zeroize::Zeroizing;

/// Why a key could not be made from a generator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyGenError {
    /// The generator refused, and nothing of it became a key. The refusal
    /// says which test it failed.
    Generator(Refusal),
    /// The words were drawn, and no key could be made of them.
    Backend(BackendError),
}

const PIN_TRIES: u8 = 3;

struct SoftwareKey {
    key_id: u8,
    label: String,
    signing: SigningKey,
}

/// Real-crypto backend with software keys.
pub struct SoftwareBackend {
    keys: Vec<SoftwareKey>,
    pin: Vec<u8>,
    pin_verified: bool,
    pin_tries_left: u8,
}

impl SoftwareBackend {
    /// Import a key from a raw scalar (32 bytes) with the default PIN.
    /// Keys stay extractable — that is the point of this backend class.
    pub fn import_key(key_id: u8, label: &str, scalar: &[u8; 32]) -> Result<Self, BackendError> {
        Self::import_key_with_pin(key_id, label, scalar, "123456")
    }

    /// Make a key from a generator: thirty-two bytes of its words, read
    /// through the checks of [`Checked`], as the scalar; protected by
    /// `pin`. The report of what the generator did comes back with the
    /// key, for the device's audit record. A generator that refuses makes
    /// no key: the refusal comes back, and nothing of the words is kept.
    pub fn from_generator_with_pin(
        key_id: u8,
        label: &str,
        generator: &mut Checked<impl WordSource>,
        pin: &str,
    ) -> Result<(Self, GeneratorReport), KeyGenError> {
        let mut scalar = Zeroizing::new([0u8; 32]);
        let report = generator
            .fill_bytes(&mut scalar[..])
            .map_err(KeyGenError::Generator)?;
        let backend =
            Self::import_key_with_pin(key_id, label, &scalar, pin).map_err(KeyGenError::Backend)?;
        Ok((backend, report))
    }

    /// Import with an explicit PIN.
    pub fn import_key_with_pin(
        key_id: u8,
        label: &str,
        scalar: &[u8; 32],
        pin: &str,
    ) -> Result<Self, BackendError> {
        let mut b = Self::empty(pin);
        b.add_key(key_id, label, scalar)?;
        Ok(b)
    }

    pub fn empty(pin: &str) -> Self {
        SoftwareBackend {
            keys: Vec::new(),
            pin: pin.as_bytes().to_vec(),
            pin_verified: false,
            pin_tries_left: PIN_TRIES,
        }
    }

    pub fn add_key(
        &mut self,
        key_id: u8,
        label: &str,
        scalar: &[u8; 32],
    ) -> Result<(), BackendError> {
        let signing = SigningKey::from_slice(scalar)
            .map_err(|_| BackendError::OperationFailed("bad scalar"))?;
        self.keys.retain(|k| k.key_id != key_id);
        self.keys.push(SoftwareKey {
            key_id,
            label: label.into(),
            signing,
        });
        Ok(())
    }
}

impl SignBackend for SoftwareBackend {
    fn discover(&self) -> Result<Vec<KeyDescriptor>, BackendError> {
        Ok(self
            .keys
            .iter()
            .map(|k| KeyDescriptor {
                key_id: k.key_id,
                algorithm: KeyAlg::EcP256,
                capabilities: capability::SIGN | capability::VERIFY,
                origin: KeyOrigin::Software,
                label: k.label.clone(),
            })
            .collect())
    }

    fn public_key(&self, key_id: u8) -> Result<PublicKeyInfo, BackendError> {
        let k = self
            .keys
            .iter()
            .find(|k| k.key_id == key_id)
            .ok_or(BackendError::UnknownKey(key_id))?;
        let vk = VerifyingKey::from(&k.signing);
        let point = vk.to_sec1_point(false);
        let fp: [u8; 32] = Sha256::digest(point.as_bytes()).into();
        Ok(PublicKeyInfo {
            algorithm: KeyAlg::EcP256,
            point: point.as_bytes().to_vec(),
            fingerprint_sha256: fp,
        })
    }

    fn auth_state(&self, key_id: u8) -> Result<AuthState, BackendError> {
        if self.keys.iter().all(|k| k.key_id != key_id) {
            return Err(BackendError::UnknownKey(key_id));
        }
        if self.pin_verified {
            Ok(AuthState::Verified)
        } else if self.pin_tries_left == 0 {
            Ok(AuthState::Locked)
        } else {
            Ok(AuthState::NeedsPin)
        }
    }

    fn verify_pin(&mut self, key_id: u8, pin: &[u8]) -> Result<(), BackendError> {
        if self.keys.iter().all(|k| k.key_id != key_id) {
            return Err(BackendError::UnknownKey(key_id));
        }
        if self.pin_tries_left == 0 {
            return Err(BackendError::PinLocked);
        }
        if constant_time_eq(pin, &self.pin) {
            self.pin_verified = true;
            self.pin_tries_left = PIN_TRIES;
            Ok(())
        } else {
            self.pin_tries_left -= 1;
            if self.pin_tries_left == 0 {
                Err(BackendError::PinLocked)
            } else {
                Err(BackendError::PinWrong {
                    tries_left: self.pin_tries_left,
                })
            }
        }
    }

    fn sign(&mut self, key_id: u8, digest: &[u8]) -> Result<Vec<u8>, BackendError> {
        if !self.pin_verified {
            return Err(BackendError::AuthRequired);
        }
        let k = self
            .keys
            .iter()
            .find(|k| k.key_id == key_id)
            .ok_or(BackendError::UnknownKey(key_id))?;
        let mut d = [0u8; 32];
        if digest.len() != 32 {
            return Err(BackendError::OperationFailed("digest must be 32 bytes"));
        }
        d.copy_from_slice(digest);
        let sig: Signature = k
            .signing
            .sign_prehash(&d)
            .map_err(|_| BackendError::OperationFailed("sign"))?;
        Ok(sig.to_bytes().to_vec())
    }

    fn verify(&self, key_id: u8, digest: &[u8], sig: &[u8]) -> Result<bool, BackendError> {
        let k = self
            .keys
            .iter()
            .find(|k| k.key_id == key_id)
            .ok_or(BackendError::UnknownKey(key_id))?;
        let vk = VerifyingKey::from(&k.signing);
        let sig = Signature::from_slice(sig)
            .map_err(|_| BackendError::OperationFailed("bad signature"))?;
        Ok(vk.verify_prehash(digest, &sig).is_ok())
    }

    fn cancel(&mut self, _op: u32) -> Result<(), BackendError> {
        // Software backend operations are synchronous; cancellation is a no-op.
        Ok(())
    }

    fn deauthenticate(&mut self) {
        self.pin_verified = false;
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use trusted_core::rng::Fault;

    fn test_scalar(b: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = b;
        s[31] = b.wrapping_add(1);
        s
    }

    #[test]
    fn sign_verify_roundtrip() {
        let mut be = SoftwareBackend::import_key(1, "ca-key", &test_scalar(0x11)).unwrap();
        be.verify_pin(1, b"123456").unwrap();
        let digest: [u8; 32] = Sha256::digest(b"payload").into();
        let sig = be.sign(1, &digest).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(be.verify(1, &digest, &sig).unwrap());
        // Tampered digest must fail.
        let mut bad = digest;
        bad[0] ^= 1;
        assert!(!be.verify(1, &bad, &sig).unwrap());
    }

    #[test]
    fn pin_enforced() {
        let mut be = SoftwareBackend::import_key(1, "k", &test_scalar(0x22)).unwrap();
        let digest = [5u8; 32];
        assert!(matches!(
            be.sign(1, &digest),
            Err(BackendError::AuthRequired)
        ));
        assert!(matches!(
            be.verify_pin(1, b"000000"),
            Err(BackendError::PinWrong { tries_left: 2 })
        ));
        be.verify_pin(1, b"123456").unwrap();
        be.sign(1, &digest).unwrap();
    }

    #[test]
    fn pin_lockout() {
        let mut be = SoftwareBackend::import_key(1, "k", &test_scalar(0x33)).unwrap();
        for i in 0..3 {
            let r = be.verify_pin(1, b"000000");
            if i < 2 {
                assert!(matches!(r, Err(BackendError::PinWrong { .. })));
            } else {
                assert!(matches!(r, Err(BackendError::PinLocked)));
            }
        }
        assert!(matches!(
            be.verify_pin(1, b"123456"),
            Err(BackendError::PinLocked)
        ));
    }

    #[test]
    fn unknown_key_is_rejected_before_pin_state() {
        let mut be = SoftwareBackend::import_key(1, "k", &test_scalar(0x55)).unwrap();
        assert!(matches!(be.auth_state(9), Err(BackendError::UnknownKey(9))));
        assert!(matches!(
            be.verify_pin(9, b"123456"),
            Err(BackendError::UnknownKey(9))
        ));
    }

    /// A generator with a script, each line a word or a fault; past the
    /// script, words that differ from the last. It counts its resets.
    struct Scripted {
        script: std::collections::VecDeque<Result<u32, Fault>>,
        resets: u32,
        last: u32,
    }

    impl Scripted {
        fn new(script: impl IntoIterator<Item = Result<u32, Fault>>) -> Self {
            Scripted {
                script: script.into_iter().collect(),
                resets: 0,
                last: 0,
            }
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

    /// The bytes a key is made of, as the checked read writes them.
    fn seed_of(words: impl IntoIterator<Item = u32>) -> [u8; 32] {
        let mut seed = [0u8; 32];
        for (slot, byte) in seed
            .iter_mut()
            .zip(words.into_iter().flat_map(u32::to_be_bytes))
        {
            *slot = byte;
        }
        seed
    }

    #[test]
    fn a_key_is_made_from_a_generator_with_the_report_of_what_it_did() {
        let mut generator = Checked::new(Scripted::new((1..=8).map(Ok)));
        let (mut backend, report) =
            SoftwareBackend::from_generator_with_pin(1, "device-ca", &mut generator, "1234")
                .expect("a healthy generator makes a key");
        assert_eq!(
            report,
            GeneratorReport {
                source: "test-words",
                resets: 0,
            }
        );
        // The key is the words: its public half is the one made from
        // exactly those bytes, and it signs, behind the PIN it was given.
        let expected = SoftwareBackend::import_key(1, "device-ca", &seed_of(1..=8)).unwrap();
        assert_eq!(
            backend.public_key(1).unwrap().point,
            expected.public_key(1).unwrap().point
        );
        assert!(matches!(
            backend.sign(1, &[7u8; 32]),
            Err(BackendError::AuthRequired)
        ));
        backend.verify_pin(1, b"1234").unwrap();
        let signature = backend.sign(1, &[7u8; 32]).unwrap();
        assert!(backend.verify(1, &[7u8; 32], &signature).unwrap());
    }

    #[test]
    fn a_key_from_a_generator_that_repeats_a_word_is_not_made() {
        let mut generator = Checked::new(Scripted::new([Ok(1), Ok(2), Ok(2)]));
        let refused =
            SoftwareBackend::from_generator_with_pin(1, "device-ca", &mut generator, "1234")
                .err()
                .expect("a repeated word refuses the key");
        assert_eq!(refused, KeyGenError::Generator(Refusal::RepeatedWord));
        // And the generator stays refused: the device draws nothing more from it.
        assert_eq!(
            generator.fill_bytes(&mut [0u8; 8]),
            Err(Refusal::RepeatedWord)
        );
    }

    #[test]
    fn a_key_from_a_generator_past_its_resets_is_not_made() {
        let mut generator = Checked::new(Scripted::new([
            Err(Fault::Seed),
            Err(Fault::Clock),
            Err(Fault::Seed),
            Err(Fault::Clock),
            Ok(1),
        ]));
        let refused =
            SoftwareBackend::from_generator_with_pin(1, "device-ca", &mut generator, "1234")
                .err()
                .expect("a generator at fault on every word refuses the key");
        assert_eq!(refused, KeyGenError::Generator(Refusal::TooManyResets));
        assert_eq!(generator.resets(), trusted_core::rng::MAX_RESETS);
    }

    #[test]
    fn a_key_records_the_resets_its_generator_took() {
        // One fault on the way, recovered from: the key is made, and the
        // report says the reset, so that the record can.
        let mut generator = Checked::new(Scripted::new([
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
            Ok(9),
        ]));
        let (_, report) =
            SoftwareBackend::from_generator_with_pin(1, "device-ca", &mut generator, "1234")
                .expect("a reset is not a refusal");
        assert_eq!(
            report,
            GeneratorReport {
                source: "test-words",
                resets: 1,
            }
        );
    }

    #[test]
    fn discovery_reports_software_origin() {
        let be = SoftwareBackend::import_key(7, "test-key", &test_scalar(0x44)).unwrap();
        let d = be.discover().unwrap();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].origin, KeyOrigin::Software);
        assert_eq!(d[0].capabilities & capability::NON_EXTRACTABLE, 0);
    }
}
