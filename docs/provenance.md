# Provenance and review record

## Origin

The prototype was built on 2026-12-17 as an optional `trusted-hsm`
application profile inside
[`Amperstrand/ccid-firmware-rs`](https://github.com/Amperstrand/ccid-firmware-rs)
at commit `f42d94e`. The deliverables were a zip of the working tree and a
three-patch series. This repository is a clean extraction of the
trusted-HSM crates, simulator, demo, and documentation from that tree.

Original artifacts preserved here:

- `provenance/patches/0001-...patch` — CA application, simulator, demo,
  evidence, docs.
- `provenance/patches/0002-...patch` — demo framing/PEM fixes.
- `provenance/patches/0003-...patch` — honest final status docs.
- `docs/history/` — the original reports and pre-review documents.

The original zip files remain in the local `hsm/` directory and are not
committed (they duplicate the patches and contain generated evidence).

## Review findings and fixes

The original final report honestly said the end-to-end demo failed. Review
found three blocking implementation bugs and several protocol issues.

### Blocking bugs fixed

1. **keyUsage extension parsing.** `parse_ku` treated the OCTET STRING
   wrapper as the BIT STRING itself, so it read the length byte as the
   unused-bits byte and rejected every CSR with a keyUsage extension. The
   parser now reads the inner `03 len unused data` TLV, enforces the
   canonical trailing-bit rule, and rejects multi-octet keyUsage.

2. **PIN verification required an active session.** `Terminal::verify_pin`
   returned `NoSession` unless a session already existed, but the APDU flow
   verifies the PIN before `TT_BEGIN`. Every demo session therefore failed
   with `6982`. PIN verification is now device-level: it uses the session
   key when one exists, otherwise the first discoverable key. Cleanup and
   timeout deauthenticate the backend so PIN state does not leak into the
   next session.

3. **X.509 signature encoding.** `assemble_certificate` placed the raw
   fixed-width `r||s` bytes directly into the `BIT STRING`. X.509 requires
   DER `SEQUENCE { r INTEGER, s INTEGER }`. The certificate parsed but every
   signature verification failed. The terminal now converts to minimal DER
   before assembly; the demo verifies with OpenSSL.

### Protocol and security fixes

- `TT_BEGIN` now returns the **session id**, not the declared total.
- `TT_BEGIN` accepts the mechanism in P2, enabling the explicit digest flow
  (`P1=0x02`, `P2=0x02`).
- `TT_RESULT_LEN`/`TT_RESULT_CHUNK` only serve the result while the exact
  completed session is active; a new session, cleanup, reject, or cancel
  clears it. Previously a stale result could be read after a new session.
- Malformed APDU lengths (`Lc` longer than the buffer) now return `6700`
  instead of being silently truncated; wrong CLA returns `6E00`.
- `TT_REVIEW` syncs the trusted UI page with the requested page.
- The JSON `status` console response was invalid JSON
  (`{"event":"state",{...}}`); it now returns a `"data"` object.
- `Terminal::sign` is mechanism-aware: `EcdsaP256Prehashed` signs the
  supplied 32-byte digest; it no longer hashes it a second time.
- Cleanup and timeout call `SignBackend::deauthenticate`.
- The simulator no longer leaves the CA key pre-authorized after bootstrap.
- Strict CSR profile: exactly one CN subject, strict DNS names, duplicate
  SAN/KU rejected, extension critical flag parsed, DER integer minimality
  enforced, keyUsage canonical trailing bits enforced.
- Fixed test fixture paths (`include_bytes!("../fixtures/...")`), the TBS
  byte-identity test, and the demo's missing `serialization` import.
- Fixed the Python demo's digest verification to use `Prehashed` and DER
  signature encoding.
- Removed unused dependencies/imports; clippy `-D warnings` is clean.

### Not fixed / out of scope

- No hardware-backed key storage. `SoftwareBackend` is still the demo
  backend and its key is extractable.
- No physical STM32F469 run; the blink image boots under Renode, but the signer transport has no Renode lane.
- No secure channel, no tamper-evident audit, no PKCS#11 provider.
- No Satochip-backed Nostr keys or OpenPGP interpreter.
- The simulator's field values are truncated to 200 bytes in the APDU
  response; the trusted UI shows the full value. This is documented, but a
  future protocol revision should page long fields rather than truncate.

## What the original patch series claimed vs. what is true now

| original claim | current state |
|---|---|
| End-to-end demo fails; OpenSSL not PASS | Demo passes all checks; OpenSSL prints `OK` |
| keyUsage parser works | Was broken; fixed and unit-tested |
| PIN verification works | Was session-bound; fixed |
| Certificate assembly unit-tested | Was assembling raw `r||s`; now DER, verified |
| APDU framing bug isolated | Fixed; result is session-bound |
| `TT_SIGN_DIGEST` exists | Not implemented; digest flow uses `TT_BEGIN` with `P1=02`, `P2=02` |
| `TT_APPROVE` in sketch | Not implemented by design; no host-callable approval |

## Post-review additions

After the review fixes, the tree gained two scoped additions:

- `trusted-firmware`: a host-testable firmware-release manifest application
  (`AppId 0x16`) with a semantic review and DER signature output. This is a
  new application, not part of the original prototype.
- `firmware/stm32f469`: a blink-only board bring-up binary that links for
  `thumbv7em-none-eabihf` and boots under Renode via
  `scripts/renode-smoke.sh`. It has not been run on hardware and is not a
  signer firmware.
- `trusted-nostr`: a host-side Nostr event parser, configurable policy,
  event-ID computation, and BIP340 Schnorr application with a software
  secp256k1 backend.
- `trusted-satochip`: the optional Satochip Nostr APDU layer and a
  `SatochipNostrBackend` adapter over a card trait, tested with a mock card;
  the real secure-channel client is still the missing adapter.
- `trusted-client` and `signer-cli`: a host TCP/console client and a CLI
  (`nostr sign`, `nostr verify`, `nostr pubkey`, `ca issue`, `digest`,
  `keys`, `status`) that drives the simulator, prints the review, approves
  via the console, signs, and verifies the result. Every command can keep
  the run's audit log and CA root with `--evidence-dir`.
- `signer-stories` and `docs/stories/`: the user stories that drive the
  real tools, and the walkthrough pages they render. The stories replaced
  three end-to-end shell scripts; CI fails when a page differs from a fresh
  run.
- `docs/research/2026-12-19-signer-prior-art.md`: the Nostr/OpenPGP/HSM
  prior-art and library survey, including local Satochip/JavaCard assets and
  the Satochip v0.16 Schnorr key-destruction hazard.
- `trusted-pkcs11`: a read-only PKCS#11 2.40 module for the simulator CA
  key, built on `native-pkcs11` (Google, Apache-2.0) and tested with OpenSC
  `pkcs11-tool`, OpenSSL's PKCS#11 provider, and the `cryptoki` client. This
  is the poor-man's-HSM compatibility surface; it auto-approves in the
  simulator and is not a production HSM. Third-party components and their
  licenses are listed in `docs/research/2026-12-19-signer-prior-art.md`,
  section 8.

Both are covered by the host test gate and CI; neither changes the security
claims in this document.
