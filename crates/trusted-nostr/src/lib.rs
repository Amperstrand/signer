//! Nostr event application for the trusted terminal.
//!
//! The host sends an unsigned NIP-01 event. The device parses it strictly,
//! computes the event ID itself, applies a configurable policy, displays the
//! event, and signs the 32-byte event ID with BIP340 Schnorr over
//! secp256k1. The host chooses relays and broadcasts the signed event; that
//! is outside this review.
//!
//! The input object must contain exactly `pubkey`, `created_at`, `kind`,
//! `tags`, and `content`. `id` and `sig` are rejected: the device computes
//! the ID and produces the signature, so the host cannot supply either.

#![cfg_attr(not(feature = "software-backend"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod app;
pub mod event;
pub mod policy;

#[cfg(feature = "software-backend")]
pub mod software;

pub use app::NostrApplication;
pub use event::NostrEvent;
pub use policy::NostrPolicy;
