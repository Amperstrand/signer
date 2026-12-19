# TASKS.md — live checklist

Legend: [x] done · [~] partial · [ ] open · [!] blocked (see BLOCKERS.md)

## Research (Hour 0–1.5)
- [x] Inventory environment & upload archive
- [x] Clone Amperstrand repos; unpack specte-rs zip
- [x] ccid-firmware-rs architecture analysis (data flow, seams, crates, tests)
- [x] specte-rs simulator/transport analysis
- [x] Prior art: Pico HSM, SC-HSM, OpenSC, SoftHSM2, YubiHSM, Keycard, SmartPGP,
      vsmartcard, Satochip/IsoApplet, PKCS#11 mechanisms, PC/SC escapes
- [x] Rust X.509/ECDSA/PKCS#11 ecosystem evaluation
- [x] Baseline tests reproduced (197 host tests pass on untouched repo)

## Milestone A — minimal HSM backend
- [x] Backend trait (discovery, pubkey, sign, verify, cancel, errors)
- [x] SoftwareBackend (P-256 + SHA-256, RustCrypto, RFC6979)
- [x] VirtualCardBackend (in-process sign-digest card applet; keys non-exportable)
- [x] MockBackend (scriptable failure injection)
- [x] Backend unit tests incl. cross-backend verify + cancel + failure paths

## Milestone B — authorization engine
- [x] Session state machine (init→receive→interpret→review→approve/reject/cancel→
      sign→result→cleanup) with bounded content
- [x] Approval binding = hash(session, content, key, mechanism, policy)
- [x] Fresh approval required after any request change; stale/duplicate approval rejected
- [x] No signature before approval; reject/cancel produce no signature
- [x] Audit event interface (JSON lines on host; structured records in core)
- [x] Trusted clock abstraction (simulated + host), provenance recorded
- [x] Property-ish/state-transition tests

## Milestone C — CA application (primary demo)
- [x] CSR parse via x509-cert request module (bounded DER)
- [x] CSR signature verification (PoP) via p256
- [x] Issuance policy (end-entity only, KU allowlist, validity bounds, alg allowlist,
      no arbitrary extensions, explicit rejects)
- [x] Authoritative TbsCertificate construction (der/x509-cert)
- [x] Review model (CA identity, subject, SAN, SPKI alg, fingerprint, validity, KU, EE/CA)
- [x] Trusted-digest signing: SHA-256 over canonical TBS; backend signs digest only
- [x] Certificate assembly + DER/PEM output (unit-tested; end-to-end OpenSSL PASS pending)
- [x] Malformed DER / oversized / unsupported-extension / changed-request tests

## Milestone D — interop
- [x] Companion client (Python) over raw-APDU TCP card surface — works
- [ ] PKCS#11 provider shim — designed only (timebox lost); see INTEROPERABILITY.md §3

## Simulator UI
- [x] Review/approval/reject/cancel screens rendered headlessly to PNG
- [x] Screenshots captured for evidence (approval + rejection flows)

## Embedded
- [x] trusted-core/-backend/-ca/-ui cross-compile to thumbv7em-none-eabihf (rlib sizes in EVIDENCE.md)
- [ ] Firmware seam: designed, not wired (BOARD-HANDOFF.md §2 has the exact patch points)

## Documentation & deliverables
- [x] PRIOR-ART.md, ARCHITECTURE.md, THREAT-MODEL.md, INTEROPERABILITY.md,
      BOARD-HANDOFF.md, REPORT.md, EVIDENCE.md
- [x] Reproducible demo scripts (scripts/trusted/)
- [x] Disposable CA + device fixtures
- [x] OpenSSL verification evidence (machine-readable)
- [x] ZIP archive + patch series for review
