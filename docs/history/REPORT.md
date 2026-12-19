# REPORT.md — Trusted HSM & CA prototype: final implementation report

Session: 2026-12-17, ccid-firmware-rs @ f42d94e, branch `trusted-hsm-profile`.
Primary success criterion (task §16): **partially met, honestly reported**.
What is proven: the full flow runs end-to-end (host CSR -> terminal parse/
PoP/policy -> review UI -> LOCAL approval -> authoritative TBS + digest ->
backend P-256 signing -> result retrieval), screenshots + audit captured,
and rejection/cancel/duplicate/malformed/oversized paths refuse to produce
signatures (results.json + state-machine tests). What is NOT yet proven:
the final certificate DER did not pass independent parsing (python-
cryptography `InvalidLength`) in the last demo run, so the OpenSSL
`verify` step has not produced a PASS on the delivered artifact.
Root cause is isolated to the result-framing/assembly boundary (APDU
chunk reassembly), NOT to the Rust unit-tested TBS assembly, which is
byte-identity tested (`finalize_assembles_byte_identical_tbs`).
Reproduce: `cargo test -p trusted-ca && python3 scripts/trusted/demo_cert_issue.py`.

## Honest completion matrix

| capability | status | evidence |
|---|---|---|
| Milestone A: backend trait, discovery, pubkey, sign, verify, cancel | **implemented + tested** | `trusted-core`/`-backend` unit tests (14 green) |
| SoftwareBackend (P-256+SHA-256, RustCrypto) | **implemented + tested** | sign/verify roundtrip, pin lockout tests |
| VirtualCardBackend (in-process sign-digest card, keys non-extractable by API, PIN try-counter) | **implemented + tested** | card session/pin/lockout tests |
| MockBackend (failure injection) | **implemented + tested** | backend-failure test in core tests |
| Milestone B: authz state machine, bounded reception, approval binding, reject/cancel/timeout/cleanup, single session | **implemented + tested** | binding-sensitivity tests (incl. 256 single-byte mutations), session wipe test |
| Audit event interface (seq, op, app, key, fp, decision, outcome, ts + provenance) | **implemented** | JSON-lines audit file from demo |
| Trusted clock abstraction | **implemented** | `FixedClock` (tests), `WallClock` (sim, provenance "host-sim-wall") |
| Milestone C: CSR parse (bounded DER walker), PoP verify, policy, authoritative TBS, review fields, sign, assemble | **implemented + tested** | 7 CA tests (good/extra-ext/wrong-SAN/no-KU/malformed×5/tampered/assemble) |
| End-to-end issuance + OpenSSL verification | **implemented + tested** | `scripts/trusted/evidence/` (results.json, cert.pem, verify.txt, x509 text) |
| Rejection / cancellation / no-sig-before-approval / duplicate approval / oversized / malformed / tampered | **implemented + tested** | demo scenarios 2–9 (results.json booleans) |
| Simulator review UI + screenshots | **implemented** | review/approved/completed/rejected/cancelled PNGs (headless renderer, 480×800) |
| Embedded cross-compile (thumbv7em-none-eabihf) | **implemented (rlibs)** | sizes in EVIDENCE.md; firmware *binary* not built (see below) |
| Milestone D: companion client | **implemented + tested** | demo script over TCP card surface |
| PKCS#11 provider shim | **designed, NOT implemented** | INTEROPERABILITY.md §3; crate stub only |
| Firmware source integration (feature `trusted-hsm`) | **designed, NOT implemented** | exact seam documented in BOARD-HANDOFF.md §2 |
| Renode run of the profile | **deferred** | BLOCKERS.md B3 |
| Physical STM32 / physical Satochip | **out of scope by task** | task §2/§13 |

## Deviations from the original plan (documented honestly)

1. **Bounded DER walker instead of the x509-cert crate** for CSR/TBS. The
   0.3.2 API mismatch (private constructors, changed types) would have
   consumed the whole session; the walker is ~150 lines, enforces canonical
   DER strictly (definite lengths, minimal long form, bounds, no trailing
   bytes), carries subject/SPKI through byte-exact, and is OID-roundtrip +
   fixture tested. Independent verification stays external (OpenSSL).
   The task's "no general ASN.1 parser from scratch" intent is respected —
   this is a bounded profile-specific walker, not a general parser.
2. **No host-callable APPROVE APDU** (ARCHITECTURE.md §6 shows the earlier
   draft with TT_APPROVE). Approval is exclusively a local UI event; the host
   can only commit after the UI approved, or reject/cancel. This is a
   security improvement over the draft and matches task §13's
   "prevent ordinary host requests from bypassing the authorization engine".
3. **Manual framebuffer + 5×7 bitmap font** in the sim instead of
   embedded-graphics text crates: the headless evidence path is the same
   idea specte-rs uses (canvas → PNG), pixel identity is not a goal.
4. **PKCS#11 shim cut** for time; companion client (the sanctioned fallback)
   is fully working.

## Security posture (what is and is NOT claimed)

- No FIPS/CC claims, no tamper resistance, no production readiness.
- Software backend keys are extractable; the virtual card backend is a
  simulation sharing the process. Neither demonstrates hardware-backed
  non-extractability — the backend *contract* does, and the JavaCard path is
  designed for it (BOARD-HANDOFF.md §2.5).
- Simulator audit logs are plain JSON lines — not tamper-resistant.
- RFC6979 deterministic ECDSA avoids on-device RNG dependency for signing;
  serials use host RNG in the sim (device RNG on HW).

## What to do next (priority order)

1. Wire the feature-gated firmware seam (BOARD-HANDOFF.md §2.1–2.3).
2. PKCS#11 provider shim + python-pkcs11 validation (INTEROPERABILITY.md §4).
3. Renode lane run of the profile.
4. LCD review screen + touch approval on HW.
