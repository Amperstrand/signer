//! A backend that routes by key id to one of several concrete backends.
//!
//! This is how a device can keep its P-256 CA key and its secp256k1 Nostr
//! key in different places (software, a Satochip, a secure element) while
//! presenting one `SignBackend` to `Terminal`. Key ids must be unique across
//! backends; the first backend that discovers a key owns it.

use alloc::boxed::Box;
use alloc::vec::Vec;

use trusted_core::backend::{AuthState, KeyDescriptor, PublicKeyInfo, SignBackend};
use trusted_core::error::BackendError;

pub struct MultiBackend {
    backends: Vec<Box<dyn SignBackend + Send>>,
}

impl MultiBackend {
    pub fn new(backends: Vec<Box<dyn SignBackend + Send>>) -> Self {
        Self { backends }
    }

    fn backend_for(&self, key_id: u8) -> Option<&dyn SignBackend> {
        self.backends
            .iter()
            .find(|b| {
                b.discover()
                    .map(|keys| keys.iter().any(|k| k.key_id == key_id))
                    .unwrap_or(false)
            })
            .map(|b| b.as_ref() as &dyn SignBackend)
    }

    fn backend_for_mut(&mut self, key_id: u8) -> Option<&mut dyn SignBackend> {
        self.backends
            .iter_mut()
            .find(|b| {
                b.discover()
                    .map(|keys| keys.iter().any(|k| k.key_id == key_id))
                    .unwrap_or(false)
            })
            .map(|b| b.as_mut() as &mut dyn SignBackend)
    }
}

impl SignBackend for MultiBackend {
    fn discover(&self) -> Result<Vec<KeyDescriptor>, BackendError> {
        let mut out = Vec::new();
        for b in &self.backends {
            out.extend(b.discover()?);
        }
        Ok(out)
    }

    fn public_key(&self, key_id: u8) -> Result<PublicKeyInfo, BackendError> {
        self.backend_for(key_id)
            .ok_or(BackendError::UnknownKey(key_id))?
            .public_key(key_id)
    }

    fn auth_state(&self, key_id: u8) -> Result<AuthState, BackendError> {
        self.backend_for(key_id)
            .ok_or(BackendError::UnknownKey(key_id))?
            .auth_state(key_id)
    }

    /// PIN verification is device-wide: every backend that owns at least one
    /// key is verified with its first key. In this prototype the backends
    /// share one device PIN. A failed backend leaves earlier successes in
    /// place; the next successful verification is required before signing.
    fn verify_pin(&mut self, _key_id: u8, pin: &[u8]) -> Result<(), BackendError> {
        for b in &mut self.backends {
            let keys = b.discover()?;
            if let Some(first) = keys.first() {
                b.verify_pin(first.key_id, pin)?;
            }
        }
        Ok(())
    }

    fn sign(&mut self, key_id: u8, digest: &[u8]) -> Result<Vec<u8>, BackendError> {
        self.backend_for_mut(key_id)
            .ok_or(BackendError::UnknownKey(key_id))?
            .sign(key_id, digest)
    }

    fn sign_schnorr(&mut self, key_id: u8, digest: &[u8]) -> Result<Vec<u8>, BackendError> {
        self.backend_for_mut(key_id)
            .ok_or(BackendError::UnknownKey(key_id))?
            .sign_schnorr(key_id, digest)
    }

    fn verify(&self, key_id: u8, digest: &[u8], sig: &[u8]) -> Result<bool, BackendError> {
        self.backend_for(key_id)
            .ok_or(BackendError::UnknownKey(key_id))?
            .verify(key_id, digest, sig)
    }

    fn verify_schnorr(&self, key_id: u8, digest: &[u8], sig: &[u8]) -> Result<bool, BackendError> {
        self.backend_for(key_id)
            .ok_or(BackendError::UnknownKey(key_id))?
            .verify_schnorr(key_id, digest, sig)
    }

    fn cancel(&mut self, op: u32) -> Result<(), BackendError> {
        for b in &mut self.backends {
            b.cancel(op)?;
        }
        Ok(())
    }

    fn deauthenticate(&mut self) {
        for b in &mut self.backends {
            b.deauthenticate();
        }
    }
}
