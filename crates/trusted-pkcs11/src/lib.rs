//! PKCS#11 provider — **not implemented**.
//!
//! This crate is a placeholder so the future provider has a stable home.
//! Standard PKCS#11 `CKM_ECDSA` is digest-only: middleware hashes on the
//! host. A provider that proxies the signer must therefore label that path
//! as **digest approval** and must never claim content awareness. The
//! content-aware path is the profile APDU surface, not a silent fallback.
//!
//! See `docs/interoperability.md` and `crates/trusted-pkcs11/README.md`.
