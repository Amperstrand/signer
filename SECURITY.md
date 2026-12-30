# Security status

This is a **prototype verified on hosts and in an emulator**, not a
production HSM or CA.

- Every key is a software key, in the simulator or made from the chip's
  random generator by the firmware at boot; it is extractable or exists for
  one boot. There is no secure key storage. The firmware reads the
  generator through checks that refuse a repeated word or a generator asking
  to be reset too often, and its first audit record says what the generator
  did; that is not a proof that the generator is healthy.
- The firmware has run on one board, on 2026-12-20 and 2026-12-21: it
  booted, the touch controller answered, the checks that need no finger
  passed (34 on the second day), and a bench camera photographed the
  panel showing every page. No finger has tapped it, no eye has judged
  the panel, and nothing has signed on hardware. Before that it had run
  only under Renode.
- No secure channel has been implemented. The audit log is hash-chained:
  `signer-cli audit verify` finds a record changed, removed or reordered
  among those kept. The chain is not signed and nothing anchors its head on
  the device, so a log cut short at its end, or rewritten whole, verifies on
  its own. A head tag the auditor kept is what tells: `signer-cli audit
  export` writes it beside a log when the log is taken, and `audit verify
  --expect-head` refuses a log whose head tag differs from it. The tag is
  worth where it was kept: one rewritten beside the log, by the hand that
  changed the log, says nothing. The firmware's records live only until
  they are read off its console.
- The firmware's PIN is fixed when its image is built (for development it
  is `1234`, by the owner's rule of 2026-12-20; a PIN set on the device is
  a roadmap item) and its clock counts from boot: a certificate it issues
  is dated from that clock.
- The PKCS#11 module is a read-only simulator surface: signing needs the
  simulator PIN and approvals are automatic (`--auto-approve`). It is for
  learning/testing, not production HSM use.
- Do not use this software to sign production certificates, firmware, or
  funds until the hardware-backed key path and boot chain have been
  independently reviewed.

To report a vulnerability, open a private GitHub security advisory against
`Amperstrand/signer` (or contact the repository owner directly). Please do
not open a public issue with exploitable detail.
