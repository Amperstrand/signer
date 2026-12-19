# Historical prototype reports

These files are the **verbatim** reports and patch-era documents produced
when the prototype was built as an optional profile inside
`ccid-firmware-rs` at commit `f42d94e`. They are kept for provenance and
review context, not as the current source of truth.

Read them with these corrections in mind:

- The original final report says the end-to-end demo failed. The review
  fixed the causes (keyUsage parsing, PIN verification before a session,
  raw `r||s` vs DER signature in X.509) and the demo now passes OpenSSL
  verification and digest-signature verification. See
  [`../verification.md`](../verification.md) and
  [`../provenance.md`](../provenance.md).
- `TT_APPROVE` and `TT_SIGN_DIGEST` in the original APDU sketch were not
  implemented. The current contract is in [`../apdu.md`](../apdu.md):
  approval is local-only, and digest signing uses the normal
  `TT_BEGIN`/`TT_CHUNK`/`TT_REVIEW`/`TT_COMMIT` session with
  `P1=0x02`, `P2=0x02`.
- The original docs mention `x509-cert`/`der`/`ecdsa` crates. The current
  implementation uses `p256` and `sha2` plus a small strict DER walker.
- The original `REPORT.md`, `STATE.md`, `TASKS.md`, `EVIDENCE.md`,
  `BLOCKERS.md`, and `NEXT.md` describe the pre-review state.

The original patch series is preserved under
[`../../provenance/patches/`](../../provenance/patches/).
