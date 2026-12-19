# BLOCKERS.md — encountered blockers and resolutions

## B1 — No root in sandbox; cannot install pcscd / OpenSC / SoftHSM2 (Milestone D)

- Impact: `pkcs11-tool`, `opensc-tool`, pcscd-backed VPCD virtual card, and SoftHSM2
  oracle cannot run in this environment.
- Evidence: `apt-get install opensc pcscd` → "Unable to acquire the dpkg frontend
  lock … Are you root?" (user is `z`, no sudo).
- Workaround taken: implemented a minimal PKCS#11 provider shim as a Rust `cdylib`
  and exercised it with `python-pkcs11` (PyPI, installed into a venv) which loads a
  PKCS#11 module directly via `ctypes`; no pcscd required. The PC/SC + OpenSC path is
  documented in INTEROPERABILITY.md §"Bench validation plan" and remains the
  recommended validation on the physical bench.
- Status: workaround implemented and tested; OpenSC path deferred.

## B2 — No physical STM32F469 board; no physical smartcard reader access

- Impact: firmware cannot be flashed/run; physical Satochip untouched (as required).
- Mitigation: all application logic lives in host-buildable no_std crates, proven by
  `cargo build --target thumbv7em-none-eabihf`; firmware seam kept behind a cargo
  feature with a host-side characterization harness. Board-side bring-up plan in
  BOARD-HANDOFF.md.
- Status: accepted scope (task explicitly defers physical testing).

## B3 — Renode lane not exercised this session

- Impact: `tests/hardware/renode/run_f469_usbip.py` exists upstream but the trusted
  profile was not validated under Renode.
- Reason: time budget prioritized end-to-end host demo + interop spike; Renode USB
  enumeration timing (~0.1 s/byte) makes full APDU sessions slow, and the profile
  seam is host-verified by `CcidTestHarness`-style tests.
- Remediation: BOARD-HANDOFF.md lists the exact command sequence to run the profile
  under Renode once the firmware feature is flashed/merged.
- Status: deferred, documented.

## B4 — specte-rs window example requires X11/Wayland client libs

- Impact: interactive desktop window cannot open in this sandbox.
- Workaround: headless rendering path (embedded-graphics Canvas → PNG), which is the
  same `specte-render` pipeline specte-rs uses for its Robot Framework evidence
  (framebuffer dump → PNG). Screenshots are produced headlessly and deterministically.
- Status: resolved for this session.

## B5 — No LICENSE file in specte-rs tree

- specte-rs crates declare `license = "MIT"` in Cargo.toml but ship no LICENSE text;
  README states intent to publish under specter-diy's MIT.
- Handling: we do not bulk-copy specte-rs code. The trusted-ui crate reuses the
  *pattern* (Canvas + PNG dump + widget hit-testing) and re-implements ~150 lines
  against embedded-graphics 0.8.2, with attribution to specte-rs for the approach.
  Where specific ideas were taken (frame dump naming, tap hit-test), they are cited.
- Status: documented; licensing note in ARCHITECTURE.md §Licensing.
