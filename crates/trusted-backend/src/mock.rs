//! Mock backend: scripted test double (no real cryptography).
//!
//! Used for failure-path tests (backend signing failure, cancellation) and
//! for asserting exactly what the terminal sent to the backend. Never used
//! in demos — it cannot produce valid signatures.

use alloc::vec;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};
#[allow(unused_imports)]
use trusted_core::backend::{
    capability, AuthState, KeyAlg, KeyDescriptor, KeyOrigin, PublicKeyInfo, SignBackend,
};
use trusted_core::error::BackendError;

/// A recorded backend call (for tests that assert terminal→backend traffic).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockCall {
    pub op: &'static str,
    pub key_id: u8,
    /// SHA-256 of the digest payload (content never stored raw).
    pub digest_fp: [u8; 32],
}

/// Scripted backend. `sig_byte` is fanned out into a 64-byte signature so
/// tests can distinguish signatures; `fail_*` knobs inject failures.
pub struct MockBackend {
    keys: Vec<KeyDescriptor>,
    pin: Vec<u8>,
    pin_verified: bool,
    sig_byte: u8,
    fail_next_sign: Option<&'static str>,
    fail_all_signs: bool,
    calls: Vec<MockCall>,
    cancelled_ops: Vec<u32>,
}

impl MockBackend {
    pub fn new(keys: &[KeyDescriptor], pin: &str) -> Self {
        MockBackend {
            keys: keys.to_vec(),
            pin: pin.as_bytes().to_vec(),
            pin_verified: false,
            sig_byte: 0xA5,
            fail_next_sign: None,
            fail_all_signs: false,
            calls: Vec::new(),
            cancelled_ops: Vec::new(),
        }
    }

    pub fn set_sig_byte(&mut self, b: u8) {
        self.sig_byte = b;
    }

    /// Inject a one-shot signing failure.
    pub fn fail_next_sign(&mut self, why: &'static str) {
        self.fail_next_sign = Some(why);
    }

    /// Inject persistent signing failures.
    pub fn fail_all_signs(&mut self) {
        self.fail_all_signs = true;
    }

    pub fn calls(&self) -> &[MockCall] {
        &self.calls
    }

    pub fn cancelled_ops(&self) -> &[u32] {
        &self.cancelled_ops
    }

    fn record(&mut self, op: &'static str, key_id: u8, payload: &[u8]) {
        self.calls.push(MockCall {
            op,
            key_id,
            digest_fp: Sha256::digest(payload).into(),
        });
    }
}

impl SignBackend for MockBackend {
    fn discover(&self) -> Result<Vec<KeyDescriptor>, BackendError> {
        Ok(self.keys.clone())
    }

    fn public_key(&self, key_id: u8) -> Result<PublicKeyInfo, BackendError> {
        let d = self
            .keys
            .iter()
            .find(|d| d.key_id == key_id)
            .ok_or(BackendError::UnknownKey(key_id))?;
        // Deterministic fake point (clearly marked; not a real key).
        let mut point = vec![0x04u8; 65];
        point[1] = 0xF0 | d.key_id;
        let fp: [u8; 32] = Sha256::digest(&point).into();
        Ok(PublicKeyInfo {
            algorithm: d.algorithm,
            point,
            fingerprint_sha256: fp,
        })
    }

    fn auth_state(&self, key_id: u8) -> Result<AuthState, BackendError> {
        if self.keys.iter().all(|k| k.key_id != key_id) {
            return Err(BackendError::UnknownKey(key_id));
        }
        if self.pin_verified {
            Ok(AuthState::Verified)
        } else {
            Ok(AuthState::NeedsPin)
        }
    }

    fn verify_pin(&mut self, key_id: u8, pin: &[u8]) -> Result<(), BackendError> {
        if self.keys.iter().all(|k| k.key_id != key_id) {
            return Err(BackendError::UnknownKey(key_id));
        }
        if pin == self.pin.as_slice() {
            self.pin_verified = true;
            Ok(())
        } else {
            Err(BackendError::PinWrong { tries_left: 3 })
        }
    }

    fn sign(&mut self, key_id: u8, digest: &[u8]) -> Result<Vec<u8>, BackendError> {
        self.record("sign", key_id, digest);
        if !self.keys.iter().any(|d| d.key_id == key_id) {
            return Err(BackendError::UnknownKey(key_id));
        }
        if self.fail_next_sign.take().is_some() || self.fail_all_signs {
            return Err(BackendError::OperationFailed("injected failure"));
        }
        Ok(alloc::vec![self.sig_byte; 64])
    }

    fn verify(&self, key_id: u8, digest: &[u8], sig: &[u8]) -> Result<bool, BackendError> {
        let _ = self;
        let _ = key_id;
        let _ = digest;
        // The mock "verifies" its own deterministic signature shape.
        Ok(sig.len() == 64 && sig.iter().all(|&b| b == self.sig_byte))
    }

    fn cancel(&mut self, op: u32) -> Result<(), BackendError> {
        self.record("cancel", 0, &op.to_be_bytes());
        self.cancelled_ops.push(op);
        Ok(())
    }

    fn deauthenticate(&mut self) {
        self.pin_verified = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(id: u8) -> KeyDescriptor {
        KeyDescriptor {
            key_id: id,
            algorithm: KeyAlg::EcP256,
            capabilities: capability::SIGN,
            origin: KeyOrigin::Software,
            label: String::from("mock"),
        }
    }

    #[test]
    fn failure_injection() {
        let mut be = MockBackend::new(&[desc(1)], "111111");
        be.verify_pin(1, b"111111").unwrap();
        be.fail_next_sign("kaboom");
        let d = [9u8; 32];
        assert!(matches!(
            be.sign(1, &d),
            Err(BackendError::OperationFailed("injected failure"))
        ));
        // One-shot: the next call succeeds.
        assert!(be.sign(1, &d).is_ok());
        be.fail_all_signs();
        assert!(be.sign(1, &d).is_err());
        assert_eq!(be.calls().len(), 3);
    }

    #[test]
    fn cancellation_recorded() {
        let mut be = MockBackend::new(&[desc(1)], "111111");
        be.cancel(42).unwrap();
        assert_eq!(be.cancelled_ops(), &[42]);
    }
}
