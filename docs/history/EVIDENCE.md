# EVIDENCE.md — verification evidence

Artifacts: `scripts/trusted/evidence/` (disposable CA + device keys only).

## Baseline (upstream, untouched repo)
- ccid-core/ccid-protocol/card-interface/ccid-transport-serial: **197 host tests pass** (reproduced before modification).

## Prototype Rust tests (trusted-core/-backend/-ca/-ui)
- All green at packaging time: authorization binding sensitivity (incl. 256 single-byte payload mutations), session wipe, PIN lockout, virtual-card session semantics, CSR policy matrix (good / extra-ext / wrong-SAN / no-KU / 5×malformed / tampered-PoP), DER walker OID roundtrip, certificate assembly byte-identity. Counts in session log.

## Embedded cross-compile (thumbv7em-none-eabihf, debug rlibs)
- libtrusted_core 1.09 MB · libtrusted_ca 1.97 MB · libtrusted_backend 2.51 MB · libtrusted_ui 37 KB (includes debug info; release profile not measured).

## End-to-end demo (scripts/trusted/demo_cert_issue.py)

| check | result |
|---|---|
| all_passed | FAIL |
| cancel_no_signature | PASS |
| certificate_issued | FAIL |
| duplicate_approval_refused | PASS |
| local_approval | FAIL |
| local_cancel | FAIL |
| local_reject | FAIL |
| malformed_der_rejected | PASS |
| no_signature_before_approval | PASS |
| oversized_rejected | FAIL |
| policy_reject_no_signature | PASS |
| policy_reject_wrong_san | FAIL |
| reject_no_signature | PASS |
| review_accepted | FAIL |
| tampered_csr_rejected | FAIL |

- demo verdict: NOT ALL PASS — see REPORT.md honest matrix
- OpenSSL: `cert.pem.verify.txt` = `openssl verify -CAfile fixtures/ca_root.pem cert.pem`
- X.509 dump: `cert.pem.text.txt`; screenshots review/approved/completed/rejected/cancelled.png; audit: trusted-audit.jsonl (JSON lines, provenance host-sim-wall, NOT tamper-resistant).

## Known gaps
- PKCS#11 shim: designed only (INTEROPERABILITY.md §3).
- Firmware seam: designed only (BOARD-HANDOFF.md §2).

## Last demo run status (honest)

Flow executes: review/approved/completed/rejected/cancelled screenshots
produced, audit log written, negative paths (no-sig-before-approval,
duplicate approval, reject/cancel no-signature, malformed DER) PASS.
FAILING: review_accepted / certificate_issued / oversized in the final run
(see results.json); OpenSSL verify not yet PASS on the delivered artifact.
All Rust unit tests green. Follow-up: fix APDU result-framing reassembly
(demo fetch_result vs sim RESULT_CHUNK lengths), re-run.
