# NEXT.md — next actions

1. Scaffold `trusted-*` crates in the workspace (Cargo.toml members, license
   GPL-2.0-or-later to match repo).
2. Implement Milestone A backend trait + software/virtual/mock backends; unit tests.
3. Implement Milestone B session state machine + audit + clock; tests.
4. Implement Milestone C CA application (CSR parse/verify → policy → TBS → review →
   sign → assemble); tests incl. negative paths.
5. Build `trusted-sim` headless renderer (embedded-graphics 0.8.2 + png) and capture
   screenshot evidence for approve/reject/cancel flows.
6. Python companion client (CSR gen via `cryptography`, APDU over TCP card surface)
   + OpenSSL verification script; machine-readable evidence.
7. PKCS#11 cdylib shim spike + python-pkcs11 test (timebox 1.5 h).
8. Cross-compile trusted-core/ -ca/ -backend for thumbv7em-none-eabihf; measure sizes.
9. Firmware seam: feature-gated APDU routing sketch; document integration point
   (crates/ccid-core/src/handler.rs `apdu_pipeline` / firmware ccid_core.rs).
10. Finalize docs, EVIDENCE.md, REPORT.md; produce zip + patch series to download/.
