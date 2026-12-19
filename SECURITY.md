# Security status

This is a **host-verified prototype**, not a production HSM or CA.

- The demo uses `SoftwareBackend`; its CA private key is extractable.
- No physical STM32F469, secure key storage, trusted display, secure
  channel, or tamper-evident audit has been implemented.
- The PKCS#11 module is a read-only simulator surface: signing needs the
  simulator PIN and approvals are automatic (`--auto-approve`). It is for
  learning/testing, not production HSM use.
- Do not use this software to sign production certificates, firmware, or
  funds until the hardware-backed key path and boot chain have been
  independently reviewed.

To report a vulnerability, open a private GitHub security advisory against
`Amperstrand/signer` (or contact the repository owner directly). Please do
not open a public issue with exploitable detail.
