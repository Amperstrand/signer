# Security status

This is a **prototype verified on hosts and in an emulator**, not a
production HSM or CA.

- Every key is a software key, in the simulator or made from the chip's
  random generator by the firmware at boot; it is extractable or exists for
  one boot. There is no secure key storage.
- The firmware has run only under Renode. No physical STM32F469 has run it;
  no panel has shown its screens; no touch controller has answered it.
- No secure channel and no tamper-evident audit has been implemented.
- The firmware's PIN is fixed when its image is built and its clock counts
  from boot: a certificate it issues is dated from that clock.
- The PKCS#11 module is a read-only simulator surface: signing needs the
  simulator PIN and approvals are automatic (`--auto-approve`). It is for
  learning/testing, not production HSM use.
- Do not use this software to sign production certificates, firmware, or
  funds until the hardware-backed key path and boot chain have been
  independently reviewed.

To report a vulnerability, open a private GitHub security advisory against
`Amperstrand/signer` (or contact the repository owner directly). Please do
not open a public issue with exploitable detail.
