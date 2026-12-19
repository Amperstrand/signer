//! Cryptographic backend contract (Milestone A).
//!
//! The terminal only ever receives *public* key material from a backend.
//! Whether a private key is extractable is a property of the backend, declared
//! by [`KeyOrigin`] / capabilities and shown on the review UI where relevant.
//!
//! Backend classes, clearly distinguished (see docs/provenance.md):
//! - `MockBackend`      — test double, no real cryptography
//! - `SoftwareBackend`  — real cryptography, host-resident keys (extractable)
//! - `VirtualCardBackend` — in-process ISO-style sign-digest card simulation,
//!   keys generated "on card", public parts only cross the API boundary
//! - (future) `JavaCardBackend` — physical card via ISO 7816 transport

/// Key algorithms supported in this prototype.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    EcP256,
    Secp256k1,
}

use alloc::vec::Vec;

impl KeyAlg {
    pub fn name(&self) -> &'static str {
        match self {
            KeyAlg::EcP256 => "EC P-256 (secp256r1)",
            KeyAlg::Secp256k1 => "secp256k1 (BIP340 Schnorr / Nostr)",
        }
    }
}

/// Signing mechanisms the profile distinguishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mechanism {
    /// Terminal hashes authoritative content (SHA-256) and signs the digest.
    /// This is the *content-aware* path.
    EcdsaP256Sha256,
    /// Caller supplies a 32-byte digest. Digest-approval semantics only.
    EcdsaP256Prehashed,
    /// BIP340 Schnorr over secp256k1. The application supplies the 32-byte
    /// event/message hash; the backend signs it directly.
    SchnorrSecp256k1Sha256,
}

impl Mechanism {
    pub fn code(&self) -> u8 {
        match self {
            Mechanism::EcdsaP256Sha256 => 0x01,
            Mechanism::EcdsaP256Prehashed => 0x02,
            Mechanism::SchnorrSecp256k1Sha256 => 0x03,
        }
    }

    pub fn from_code(c: u8) -> Option<Self> {
        match c {
            0x01 => Some(Mechanism::EcdsaP256Sha256),
            0x02 => Some(Mechanism::EcdsaP256Prehashed),
            0x03 => Some(Mechanism::SchnorrSecp256k1Sha256),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Mechanism::EcdsaP256Sha256 => "ECDSA P-256 with SHA-256 (terminal-computed digest)",
            Mechanism::EcdsaP256Prehashed => "ECDSA P-256 over supplied digest (digest approval)",
            Mechanism::SchnorrSecp256k1Sha256 => {
                "BIP340 Schnorr over secp256k1 (supplied 32-byte hash)"
            }
        }
    }
}

/// Capabilities per key, following the YubiHSM2 immutable-capability pattern.
pub mod capability {
    pub const SIGN: u16 = 1 << 0;
    pub const VERIFY: u16 = 1 << 1;
    pub const NON_EXTRACTABLE: u16 = 1 << 2;
}

/// Where a key was created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOrigin {
    /// Generated inside the backend (card/firmware) — intended non-extractable.
    Generated,
    /// Exists on the host — extractable by construction; must never be
    /// presented as hardware-backed.
    Software,
}

/// Public description of a key discoverable on the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDescriptor {
    pub key_id: u8,
    pub algorithm: KeyAlg,
    pub capabilities: u16,
    pub origin: KeyOrigin,
    pub label: alloc::string::String,
}

/// Public key information (never private material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyInfo {
    pub algorithm: KeyAlg,
    /// Public point: uncompressed SEC1 (65 bytes) for P-256, or the x-only
    /// coordinate (32 bytes) for secp256k1/Nostr.
    pub point: Vec<u8>,
    /// SHA-256 over the SEC1 point (display fingerprint).
    pub fingerprint_sha256: [u8; 32],
}

/// Authentication state of a key on its backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthState {
    /// PIN must be verified before signing.
    NeedsPin,
    /// PIN verified in the current backend session.
    Verified,
    /// Retry counter exhausted.
    Locked,
}

/// The backend contract. Implementations must keep private keys behind this
/// trait; nothing in the terminal ever serializes private material.
pub trait SignBackend {
    /// Token/key discovery.
    fn discover(&self) -> Result<Vec<KeyDescriptor>, crate::error::BackendError>;

    /// Public-key retrieval.
    fn public_key(&self, key_id: u8) -> Result<PublicKeyInfo, crate::error::BackendError>;

    /// Current authentication state for a key.
    fn auth_state(&self, key_id: u8) -> Result<AuthState, crate::error::BackendError>;

    /// Verify a PIN (try counters enforced by the backend).
    fn verify_pin(&mut self, key_id: u8, pin: &[u8]) -> Result<(), crate::error::BackendError>;

    /// Sign a 32-byte digest; returns the raw r||s signature (64 bytes).
    fn sign(&mut self, key_id: u8, digest: &[u8]) -> Result<Vec<u8>, crate::error::BackendError>;

    /// Verify a raw r||s signature over a digest (defense in depth).
    fn verify(
        &self,
        key_id: u8,
        digest: &[u8],
        sig: &[u8],
    ) -> Result<bool, crate::error::BackendError>;

    /// Sign a 32-byte hash with BIP340 Schnorr over secp256k1; returns the
    /// 64-byte `R || s` signature. The default refuses: only secp256k1
    /// backends implement this.
    fn sign_schnorr(
        &mut self,
        _key_id: u8,
        _digest: &[u8],
    ) -> Result<Vec<u8>, crate::error::BackendError> {
        Err(crate::error::BackendError::UnsupportedAlgorithm)
    }

    /// Verify a BIP340 Schnorr signature over a 32-byte hash.
    fn verify_schnorr(
        &self,
        _key_id: u8,
        _digest: &[u8],
        _sig: &[u8],
    ) -> Result<bool, crate::error::BackendError> {
        Err(crate::error::BackendError::UnsupportedAlgorithm)
    }

    /// Explicit operation cancellation (best effort).
    fn cancel(&mut self, op: u32) -> Result<(), crate::error::BackendError>;

    /// End the authenticated session for this backend (PIN forgotten).
    /// Called when the terminal session is cleaned up or times out. A
    /// backend may keep its keys, but it must require a fresh PIN before
    /// the next signing operation.
    fn deauthenticate(&mut self);
}
