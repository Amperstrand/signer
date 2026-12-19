//! Optional Satochip backend for the Nostr key.
//!
//! Satochip v0.14-0.2+ supports BIP340 Schnorr for Nostr without key
//! tweaking. This crate provides the APDU command layer and a
//! [`SatochipNostrBackend`] that routes `SignBackend` calls to a
//! [`SatochipNostrCard`] adapter. The adapter owns the secure channel, PIN,
//! and BIP32 session; the backend owns the `trusted-core` contract.
//!
//! The real card adapter is intentionally separate: `specte-rs` already has
//! the secure-channel and PIN client, but it does not expose the two Nostr
//! commands. Add `taproot_bypass` and `sign_schnorr_hash` there, then
//! implement this trait.

pub mod apdu;
pub mod backend;

pub use apdu::{
    bypass_tweak_apdu, parse_bypass_response, parse_schnorr_signature, sign_schnorr_apdu,
    INS_SIGN_SCHNORR_HASH, INS_TAPROOT_TWEAK, P2_BYPASS_TWEAK,
};
pub use backend::{SatochipNostrBackend, SatochipNostrCard};
