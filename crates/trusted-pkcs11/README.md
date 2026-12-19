# trusted-pkcs11 — status: not implemented

This crate is a **documented stub**, not a working PKCS#11 provider. It
exists so the eventual provider has a home and so the interface boundary is
explicit:

- Standard PKCS#11 `CKM_ECDSA` is digest-only: the middleware hashes on the
  host. That cannot provide content-aware authorization.
- The signer's content-aware path is the profile APDU surface (or a
  companion client over it), not a silent digest fallback.
- A future provider should expose `CKM_ECDSA` as **digest approval** and
  proxy the profile APDUs to the simulator/device. It must never label a
  digest-only operation as content signing.

See `docs/interoperability.md` for the design and the bench validation plan.
