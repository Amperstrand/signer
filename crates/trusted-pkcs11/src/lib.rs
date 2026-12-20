//! Read-only PKCS#11 2.40 module for the trusted signer.
//!
//! This is the "poor man's HSM": a standard PKCS#11 token that exposes the
//! simulator's P-256 CA key and certificate, so that common HSM and CA
//! tooling (OpenSC `pkcs11-tool`, p11-kit, OpenSSL's PKCS#11 provider) can be
//! learned and tested without hardware. It is **not** a production HSM.
//!
//! # What is reused
//!
//! The PKCS#11 state machine is [`native_pkcs11`], Google's Rust module
//! framework: sessions, object search, attributes, sign contexts, the
//! function list, and `CKR_FUNCTION_NOT_SUPPORTED` for everything else.
//! This crate only supplies what is specific to the signer (see
//! [`functions`] and [`backend`]):
//!
//! - three token objects that all describe the CA key: the private key
//!   (`ca-root`, signing only), its public key (`ca-root-public`), and the
//!   root certificate (`ca-root-cert`), with `CKA_ID = 01`;
//! - `CKM_ECDSA`, returned as the raw `r || s` concatenation (64 bytes) that
//!   PKCS#11 v2.40 section 2.3.1 requires. Clients convert it to DER for
//!   X.509: OpenSSL's PKCS#11 provider does so itself, and `pkcs11-tool`
//!   writes it verbatim. An input of any length is taken, as the standard
//!   says, and reduced to the 32 bytes the device signs. The device labels
//!   every such operation DIGEST ONLY;
//! - the device PIN at `C_Login`, and a login requirement at `C_SignInit`.
//!   `C_Logout`, the last `C_CloseSession` and `C_Finalize` end the login on
//!   the device too (`TT_DEAUTH`);
//! - the CA public key, read from the device (`TT_PUBKEY`) when the module
//!   starts. The root certificate comes from the simulator's fixtures, and
//!   the module does not start unless the two describe one key.
//!
//! Not provided: key generation or import, token or PIN management, RSA,
//! AES, digests, verify, wrap/unwrap, and persistence across simulator
//! restarts.
//!
//! # Approval
//!
//! PKCS#11 has no interactive approval step. The simulator therefore runs
//! with automatic approval whenever this module starts it. That is a
//! **simulator-only test mode**: a real deployment needs a policy that fits
//! the PKCS#11 model, and auto-approval must never reach a hardware signer.
//!
//! # Environment
//!
//! - `SIGNER_SIM_PORT` and `SIGNER_SIM_FIXTURES`: attach to a running
//!   simulator, so separate processes share one token identity (the mode
//!   `scripts/e2e-pkcs11.sh` uses).
//! - `SIGNER_SIM_BIN`: simulator to start otherwise (default
//!   `target/debug/trusted-sim`).
//! - `SIGNER_PKCS11_TRACE`: opt in to `tracing` output from this module and
//!   the framework, filtered by `RUST_LOG` (for example
//!   `RUST_LOG=native_pkcs11=info`). The module is silent without it.
//!   Tracing keeps per-thread state that glibc destroys before a host's exit
//!   handlers run, so with tracing enabled at `INFO` or below a host that
//!   calls back into the module while exiting (OpenSSL does) can abort at
//!   exit, after its work is done. Use it for diagnosis, not in production.
//!
//! # Forks
//!
//! A child forked after `C_Initialize` inherits the module's state, and the
//! state is its parent's: the simulator it names and the socket to it. So
//! the first thing the child does with the module is to forget what it
//! inherited, without touching it. It never stops the parent's simulator or
//! writes to its socket, and it answers `CKR_CRYPTOKI_NOT_INITIALIZED` until
//! it calls `C_Initialize` itself, which then works as on a module just
//! loaded. `pkcs11-tool --test-fork` checks exactly that, and so does a
//! test.

#![allow(non_snake_case, non_camel_case_types, clippy::missing_safety_doc)]

mod adapter;
mod backend;
mod functions;
