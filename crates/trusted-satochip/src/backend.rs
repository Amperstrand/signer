//! `SignBackend` adapter for a Satochip-hosted Nostr key.

use core::cell::RefCell;
use std::vec::Vec;

use secp256k1::schnorr::{self, Signature};
use secp256k1::XOnlyPublicKey;
use sha2::{Digest, Sha256};
use trusted_core::backend::{
    capability, AuthState, KeyAlg, KeyDescriptor, KeyOrigin, PublicKeyInfo, SignBackend,
};
use trusted_core::error::BackendError;

/// The card adapter. Implementations own the secure channel, PIN session,
/// BIP32 derivation, and the two Satochip Nostr commands.
pub trait SatochipNostrCard {
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), BackendError>;
    fn deauthenticate(&mut self);
    fn auth_state(&self) -> AuthState;
    /// Return the x-only public key at `path`, staging the key for signing.
    fn public_xonly(&mut self, path: &[u32]) -> Result<[u8; 32], BackendError>;
    /// Sign a 32-byte hash with the key staged by `public_xonly`.
    fn sign_schnorr(&mut self, path: &[u32], hash: &[u8; 32]) -> Result<[u8; 64], BackendError>;
}

/// A `SignBackend` that keeps the Nostr key on a Satochip.
pub struct SatochipNostrBackend<C> {
    card: RefCell<C>,
    key_id: u8,
    path: Vec<u32>,
    public: RefCell<Option<[u8; 32]>>,
}

impl<C: SatochipNostrCard> SatochipNostrBackend<C> {
    pub fn new(card: C, key_id: u8, path: &[u32]) -> Self {
        Self {
            card: RefCell::new(card),
            key_id,
            path: path.to_vec(),
            public: RefCell::new(None),
        }
    }

    fn public(&self) -> Result<[u8; 32], BackendError> {
        if let Some(pk) = *self.public.borrow() {
            return Ok(pk);
        }
        let pk = self.card.borrow_mut().public_xonly(&self.path)?;
        *self.public.borrow_mut() = Some(pk);
        Ok(pk)
    }
}

impl<C: SatochipNostrCard> SignBackend for SatochipNostrBackend<C> {
    fn discover(&self) -> Result<Vec<KeyDescriptor>, BackendError> {
        Ok(vec![KeyDescriptor {
            key_id: self.key_id,
            algorithm: KeyAlg::Secp256k1,
            capabilities: capability::SIGN | capability::VERIFY | capability::NON_EXTRACTABLE,
            origin: KeyOrigin::Generated,
            label: "satochip-nostr".into(),
        }])
    }

    fn public_key(&self, key_id: u8) -> Result<PublicKeyInfo, BackendError> {
        if key_id != self.key_id {
            return Err(BackendError::UnknownKey(key_id));
        }
        let pk = self.public()?;
        let fp: [u8; 32] = Sha256::digest(pk).into();
        Ok(PublicKeyInfo {
            algorithm: KeyAlg::Secp256k1,
            point: pk.to_vec(),
            fingerprint_sha256: fp,
        })
    }

    fn auth_state(&self, key_id: u8) -> Result<AuthState, BackendError> {
        if key_id != self.key_id {
            return Err(BackendError::UnknownKey(key_id));
        }
        Ok(self.card.borrow().auth_state())
    }

    fn verify_pin(&mut self, key_id: u8, pin: &[u8]) -> Result<(), BackendError> {
        if key_id != self.key_id {
            return Err(BackendError::UnknownKey(key_id));
        }
        self.card.borrow_mut().verify_pin(pin)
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
        if digest.len() != 32 {
            return Err(BackendError::OperationFailed("digest must be 32 bytes"));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(digest);
        Ok(self
            .card
            .borrow_mut()
            .sign_schnorr(&self.path, &hash)?
            .to_vec())
    }

    fn verify_schnorr(&self, key_id: u8, digest: &[u8], sig: &[u8]) -> Result<bool, BackendError> {
        if key_id != self.key_id {
            return Err(BackendError::UnknownKey(key_id));
        }
        if digest.len() != 32 || sig.len() != 64 {
            return Ok(false);
        }
        let pk = self.public()?;
        let xonly = XOnlyPublicKey::from_byte_array(pk)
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
        self.card.borrow_mut().deauthenticate();
        self.public.borrow_mut().take();
    }
}

/// A host-only card double used by tests. It uses a software secp256k1 key
/// and does not implement the Satochip secure channel.
#[cfg(feature = "mock")]
use secp256k1::{Keypair, PublicKey, SecretKey};

#[cfg(feature = "mock")]
pub struct MockSatochipCard {
    secret: SecretKey,
    public: [u8; 32],
    pin: Vec<u8>,
    verified: bool,
}

#[cfg(feature = "mock")]
impl MockSatochipCard {
    pub fn new(secret: &[u8; 32], pin: &str) -> Result<Self, BackendError> {
        let secret = SecretKey::from_secret_bytes(*secret)
            .map_err(|_| BackendError::OperationFailed("bad secret"))?;
        let public = PublicKey::from_secret_key(&secret)
            .x_only_public_key()
            .0
            .to_byte_array();
        Ok(Self {
            secret,
            public,
            pin: pin.as_bytes().to_vec(),
            verified: false,
        })
    }
}

#[cfg(feature = "mock")]
impl SatochipNostrCard for MockSatochipCard {
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), BackendError> {
        if pin == self.pin.as_slice() {
            self.verified = true;
            Ok(())
        } else {
            Err(BackendError::PinWrong { tries_left: 2 })
        }
    }

    fn deauthenticate(&mut self) {
        self.verified = false;
    }

    fn auth_state(&self) -> AuthState {
        if self.verified {
            AuthState::Verified
        } else {
            AuthState::NeedsPin
        }
    }

    fn public_xonly(&mut self, _path: &[u32]) -> Result<[u8; 32], BackendError> {
        if !self.verified {
            return Err(BackendError::AuthRequired);
        }
        Ok(self.public)
    }

    fn sign_schnorr(&mut self, _path: &[u32], hash: &[u8; 32]) -> Result<[u8; 64], BackendError> {
        if !self.verified {
            return Err(BackendError::AuthRequired);
        }
        let keypair = Keypair::from_secret_key(&self.secret);
        Ok(*schnorr::sign(hash, &keypair).as_byte_array())
    }
}

#[cfg(all(test, feature = "mock"))]
mod tests {
    use super::*;

    #[test]
    fn backend_routes_nostr_signing_to_the_card() {
        let card = MockSatochipCard::new(&[9u8; 32], "123456").unwrap();
        let mut backend = SatochipNostrBackend::new(card, 2, &[44, 1237, 0, 0, 0]);
        assert_eq!(backend.discover().unwrap()[0].algorithm, KeyAlg::Secp256k1);
        assert!(matches!(
            backend.sign_schnorr(2, &[1u8; 32]),
            Err(BackendError::AuthRequired)
        ));
        backend.verify_pin(2, b"123456").unwrap();
        let sig = backend.sign_schnorr(2, &[1u8; 32]).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(backend.verify_schnorr(2, &[1u8; 32], &sig).unwrap());
        backend.deauthenticate();
        assert_eq!(backend.auth_state(2).unwrap(), AuthState::NeedsPin);
    }
}
