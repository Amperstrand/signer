//! Host-only software secp256k1 backend for the simulator and tests.
//!
//! This is real BIP340 cryptography, but the key is software and extractable.
//! It is not a hardware backend. The optional Satochip adapter is separate.

use alloc::vec::Vec;

use secp256k1::schnorr::{self, Signature};
use secp256k1::{Keypair, PublicKey, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};
use trusted_core::backend::{
    capability, AuthState, KeyAlg, KeyDescriptor, KeyOrigin, PublicKeyInfo, SignBackend,
};
use trusted_core::error::BackendError;

const PIN_TRIES: u8 = 3;

pub struct NostrSoftwareBackend {
    key_id: u8,
    secret: SecretKey,
    public_xonly: [u8; 32],
    pin: Vec<u8>,
    pin_verified: bool,
    pin_tries_left: u8,
}

impl NostrSoftwareBackend {
    pub fn from_secret(key_id: u8, secret: &[u8; 32], pin: &str) -> Result<Self, BackendError> {
        let secret = SecretKey::from_secret_bytes(*secret)
            .map_err(|_| BackendError::OperationFailed("bad nostr secret"))?;
        let public = PublicKey::from_secret_key(&secret);
        let xonly = public.x_only_public_key().0.to_byte_array();
        Ok(Self {
            key_id,
            secret,
            public_xonly: xonly,
            pin: pin.as_bytes().to_vec(),
            pin_verified: false,
            pin_tries_left: PIN_TRIES,
        })
    }

    pub fn public_xonly(&self) -> [u8; 32] {
        self.public_xonly
    }
}

impl SignBackend for NostrSoftwareBackend {
    fn discover(&self) -> Result<Vec<KeyDescriptor>, BackendError> {
        Ok(alloc::vec![KeyDescriptor {
            key_id: self.key_id,
            algorithm: KeyAlg::Secp256k1,
            capabilities: capability::SIGN | capability::VERIFY,
            origin: KeyOrigin::Software,
            label: "nostr-software".into(),
        }])
    }

    fn public_key(&self, key_id: u8) -> Result<PublicKeyInfo, BackendError> {
        if key_id != self.key_id {
            return Err(BackendError::UnknownKey(key_id));
        }
        let fp: [u8; 32] = Sha256::digest(self.public_xonly).into();
        Ok(PublicKeyInfo {
            algorithm: KeyAlg::Secp256k1,
            point: self.public_xonly.to_vec(),
            fingerprint_sha256: fp,
        })
    }

    fn auth_state(&self, key_id: u8) -> Result<AuthState, BackendError> {
        if key_id != self.key_id {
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
        if key_id != self.key_id {
            return Err(BackendError::UnknownKey(key_id));
        }
        if self.pin_tries_left == 0 {
            return Err(BackendError::PinLocked);
        }
        if pin == self.pin.as_slice() {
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

    fn sign(&mut self, _key_id: u8, _digest: &[u8]) -> Result<Vec<u8>, BackendError> {
        Err(BackendError::UnsupportedAlgorithm)
    }

    fn verify(&self, _key_id: u8, _digest: &[u8], _sig: &[u8]) -> Result<bool, BackendError> {
        Err(BackendError::UnsupportedAlgorithm)
    }

    fn sign_schnorr(&mut self, key_id: u8, digest: &[u8]) -> Result<Vec<u8>, BackendError> {
        if key_id != self.key_id {
            return Err(BackendError::UnknownKey(key_id));
        }
        if !self.pin_verified {
            return Err(BackendError::AuthRequired);
        }
        if digest.len() != 32 {
            return Err(BackendError::OperationFailed("digest must be 32 bytes"));
        }
        let keypair = Keypair::from_secret_key(&self.secret);
        let signature = schnorr::sign(digest, &keypair);
        Ok(signature.as_byte_array().to_vec())
    }

    fn verify_schnorr(&self, key_id: u8, digest: &[u8], sig: &[u8]) -> Result<bool, BackendError> {
        if key_id != self.key_id {
            return Err(BackendError::UnknownKey(key_id));
        }
        if digest.len() != 32 || sig.len() != 64 {
            return Ok(false);
        }
        let xonly = XOnlyPublicKey::from_byte_array(self.public_xonly)
            .map_err(|_| BackendError::OperationFailed("bad public key"))?;
        let mut raw = [0u8; 64];
        raw.copy_from_slice(sig);
        let signature = Signature::from_byte_array(raw);
        Ok(schnorr::verify(&signature, digest, &xonly).is_ok())
    }

    fn cancel(&mut self, _op: u32) -> Result<(), BackendError> {
        Ok(())
    }

    fn deauthenticate(&mut self) {
        self.pin_verified = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schnorr_sign_verify_roundtrip() {
        let mut backend = NostrSoftwareBackend::from_secret(2, &[7u8; 32], "123456").unwrap();
        assert!(matches!(
            backend.sign_schnorr(2, &[1u8; 32]),
            Err(BackendError::AuthRequired)
        ));
        backend.verify_pin(2, b"123456").unwrap();
        let sig = backend.sign_schnorr(2, &[1u8; 32]).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(backend.verify_schnorr(2, &[1u8; 32], &sig).unwrap());
        assert!(!backend.verify_schnorr(2, &[2u8; 32], &sig).unwrap());
        assert!(matches!(
            backend.sign(2, &[1u8; 32]),
            Err(BackendError::UnsupportedAlgorithm)
        ));
    }

    #[test]
    fn pin_lockout() {
        let mut backend = NostrSoftwareBackend::from_secret(2, &[7u8; 32], "123456").unwrap();
        for _ in 0..3 {
            let _ = backend.verify_pin(2, b"000000");
        }
        assert!(matches!(
            backend.verify_pin(2, b"123456"),
            Err(BackendError::PinLocked)
        ));
    }
}
