//! Cryptographic backends for the trusted terminal (Milestone A).
//!
//! Classes (kept deliberately distinct — see docs/provenance.md):
//! - [`software::SoftwareBackend`]   real RustCrypto ECDSA, host-resident keys,
//!   extractable by construction. A software key does NOT demonstrate
//!   hardware-backed non-extractability. A key can be made from a
//!   generator through the checked read of `trusted_core::rng`
//!   ([`KeyGenError`] says why one was not).
//! - [`virtual_card::VirtualCardBackend`] in-process ISO 7816-style
//!   sign-digest card simulation: keys are generated "on card", only public
//!   parts cross the API boundary, PIN + try-counter enforced.
//! - [`mock::MockBackend`] scripted test double for failure-path tests.
//!
//! No cryptographic primitives are implemented here; ECDSA P-256 / SHA-256
//! come from RustCrypto (`p256`, `sha2`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod mock;
pub mod multi;
pub mod software;
pub mod virtual_card;

pub use mock::MockBackend;
pub use multi::MultiBackend;
pub use software::{KeyGenError, SoftwareBackend};
pub use virtual_card::VirtualCardBackend;
