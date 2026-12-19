//! Virtual card backend: an in-process ISO 7816-style sign-digest card.
//!
//! This is the closest stand-in to a physical JavaCard for the prototype:
//! keys are generated "on card", the private scalar never crosses the API
//! boundary (only signatures and public points do), and PIN + try-counter
//! semantics are enforced inside the card. It is still a *simulation* —
//! the card and the host share a process — and is labeled as such everywhere.

use alloc::string::String;
use alloc::vec::Vec;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use trusted_core::backend::{
    capability, AuthState, KeyAlg, KeyDescriptor, KeyOrigin, PublicKeyInfo, SignBackend,
};
use trusted_core::error::BackendError;

const PIN_TRIES: u8 = 3;
/// AID of the simulated sign-digest card applet.
pub const CARD_AID: [u8; 5] = [0xF0, 0x53, 0x41, 0x54, 0x56];

struct CardKey {
    key_id: u8,
    label: String,
    /// Private scalar lives inside the "card"; there is deliberately no
    /// accessor for it (non-extractable by API shape).
    signing: SigningKey,
}

struct CardState {
    keys: Vec<CardKey>,
    pin: Vec<u8>,
    pin_tries_left: u8,
    pin_verified: bool,
    selected: Option<[u8; 5]>,
}

/// Simulated sign-digest smartcard backend.
pub struct VirtualCardBackend {
    card: CardState,
}

impl VirtualCardBackend {
    /// Create a card with a PIN (as a physical card would personalize).
    pub fn new(pin: &str) -> Self {
        VirtualCardBackend {
            card: CardState {
                keys: Vec::new(),
                pin: pin.as_bytes().to_vec(),
                pin_tries_left: PIN_TRIES,
                pin_verified: false,
                selected: None,
            },
        }
    }

    /// Card-lifecycle op (SELECT AID): opens the card session. Not part of
    /// the SignBackend contract — transport adapters call it explicitly.
    pub fn select(&mut self, aid: &[u8]) -> Result<(), BackendError> {
        if aid == CARD_AID {
            self.card.selected = Some(CARD_AID);
            Ok(())
        } else {
            Err(BackendError::OperationFailed("unknown AID"))
        }
    }

    /// Card-side key generation. On a real card the scalar comes from the
    /// card's internal RNG; in this simulation the host injects the seed
    /// (documented limitation — the sim does not demonstrate RNG isolation).
    pub fn generate_key(
        &mut self,
        key_id: u8,
        label: &str,
        seed: &[u8; 32],
    ) -> Result<(), BackendError> {
        let signing =
            SigningKey::from_slice(seed).map_err(|_| BackendError::OperationFailed("bad seed"))?;
        self.card.keys.retain(|k| k.key_id != key_id);
        self.card.keys.push(CardKey {
            key_id,
            label: label.into(),
            signing,
        });
        Ok(())
    }

    /// Card-lifecycle op: RESET (ends session, clears PIN state).
    pub fn reset(&mut self) {
        self.card.pin_verified = false;
        self.card.selected = None;
    }
}

impl SignBackend for VirtualCardBackend {
    fn discover(&self) -> Result<Vec<KeyDescriptor>, BackendError> {
        Ok(self
            .card
            .keys
            .iter()
            .map(|k| KeyDescriptor {
                key_id: k.key_id,
                algorithm: KeyAlg::EcP256,
                capabilities: capability::SIGN | capability::VERIFY | capability::NON_EXTRACTABLE,
                origin: KeyOrigin::Generated,
                label: k.label.clone(),
            })
            .collect())
    }

    fn public_key(&self, key_id: u8) -> Result<PublicKeyInfo, BackendError> {
        let k = self
            .card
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
        if self.card.keys.iter().all(|k| k.key_id != key_id) {
            return Err(BackendError::UnknownKey(key_id));
        }
        if self.card.pin_verified {
            Ok(AuthState::Verified)
        } else if self.card.pin_tries_left == 0 {
            Ok(AuthState::Locked)
        } else {
            Ok(AuthState::NeedsPin)
        }
    }

    fn verify_pin(&mut self, key_id: u8, pin: &[u8]) -> Result<(), BackendError> {
        if self.card.keys.iter().all(|k| k.key_id != key_id) {
            return Err(BackendError::UnknownKey(key_id));
        }
        if self.card.selected.is_none() {
            return Err(BackendError::AuthRequired); // card not selected
        }
        if self.card.pin_tries_left == 0 {
            return Err(BackendError::PinLocked);
        }
        if constant_time_eq(pin, &self.card.pin) {
            self.card.pin_verified = true;
            self.card.pin_tries_left = PIN_TRIES;
            Ok(())
        } else {
            self.card.pin_tries_left -= 1;
            if self.card.pin_tries_left == 0 {
                Err(BackendError::PinLocked)
            } else {
                Err(BackendError::PinWrong {
                    tries_left: self.card.pin_tries_left,
                })
            }
        }
    }

    fn sign(&mut self, key_id: u8, digest: &[u8]) -> Result<Vec<u8>, BackendError> {
        if self.card.selected.is_none() {
            return Err(BackendError::AuthRequired); // no card session
        }
        if !self.card.pin_verified {
            return Err(BackendError::AuthRequired);
        }
        let k = self
            .card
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
            .card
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
        // Sign-digest card ops are synchronous; cancel clears the session.
        self.card.selected = None;
        Ok(())
    }

    fn deauthenticate(&mut self) {
        self.card.pin_verified = false;
        self.card.selected = None;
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

    fn seed(b: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = b;
        s[30] = 0xDE;
        s[31] = 0xAD;
        s
    }

    #[test]
    fn key_is_non_extractable_by_api() {
        let mut card = VirtualCardBackend::new("246810");
        card.generate_key(1, "ca", &seed(0x55)).unwrap();
        // Only discovery + public key + signatures cross the boundary:
        let d = card.discover().unwrap();
        assert_eq!(
            d[0].capabilities & capability::NON_EXTRACTABLE,
            capability::NON_EXTRACTABLE
        );
        assert_eq!(d[0].origin, KeyOrigin::Generated);
        let pk = card.public_key(1).unwrap();
        assert_eq!(pk.point.len(), 65);
        assert_eq!(pk.point[0], 0x04);
    }

    #[test]
    fn card_session_and_pin_required() {
        let mut card = VirtualCardBackend::new("246810");
        card.generate_key(1, "ca", &seed(0x66)).unwrap();
        let digest: [u8; 32] = Sha256::digest(b"x").into();
        // Not selected -> auth required (like a card that was never powered).
        assert!(matches!(
            card.sign(1, &digest),
            Err(BackendError::AuthRequired)
        ));
        card.select(&CARD_AID).unwrap();
        assert!(matches!(
            card.sign(1, &digest),
            Err(BackendError::AuthRequired)
        ));
        assert!(matches!(
            card.verify_pin(1, b"000000"),
            Err(BackendError::PinWrong { tries_left: 2 })
        ));
        card.verify_pin(1, b"246810").unwrap();
        let sig = card.sign(1, &digest).unwrap();
        assert!(card.verify(1, &digest, &sig).unwrap());
        // Reset ends the session.
        card.reset();
        assert!(matches!(
            card.sign(1, &digest),
            Err(BackendError::AuthRequired)
        ));
    }

    #[test]
    fn pin_lockout_on_card() {
        let mut card = VirtualCardBackend::new("246810");
        card.generate_key(1, "ca", &seed(0x77)).unwrap();
        card.select(&CARD_AID).unwrap();
        for i in 0..3 {
            let r = card.verify_pin(1, b"000000");
            if i < 2 {
                assert!(matches!(r, Err(BackendError::PinWrong { .. })));
            } else {
                assert!(matches!(r, Err(BackendError::PinLocked)));
            }
        }
        assert_eq!(card.auth_state(1).unwrap(), AuthState::Locked);
    }
}
