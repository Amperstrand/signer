# STATE.md — Trusted HSM & CA prototype (project state)

Last updated: 2026-12-17 (session start ~Hour 0)

## Mission

Minimal trusted HSM + certificate-authority prototype as an optional application
profile inside ccid-firmware-rs. Host is untrusted; content interpretation,
authorization, policy enforcement and authoritative digest calculation run on the
"terminal" (device logic). Primary demo: CSR in → review on trusted UI → approval →
X.509 out → independently verified with OpenSSL.

## Environment facts (established)

- Sandbox: no physical STM32, no physical reader access, no root (cannot install
  pcscd/OpenSC/SoftHSM). OpenSSL 3.5.9, Python 3.12 + cryptography 44.0.3 present.
- Rust 1.99.0 installed + thumbv7em-none-eabihf target (matches repo rust-toolchain.toml).
- ccid-firmware-rs @ f42d94e (2026-12 branch main), fork branch: `trusted-hsm-profile`.
- specte-rs supplied as zip upload; unpacked at work/repos/specte-unpack/specte-rs-main (read-only source material, MIT-declared).
- GitHub, crates.io, PyPI reachable.

## Architecture decision (recorded)

- New host-buildable, no_std(+alloc) crates inside the ccid-firmware-rs workspace:
  `trusted-core` (dispatcher/authz/audit/interpreter traits), `trusted-backend`
  (backend trait + software/virtual-card/mock backends), `trusted-ca` (CSR parse,
  policy, TBS build, digest+sign), `trusted-ui` (view model, no_std), `trusted-sim`
  (host simulator: PNG frame dumps + JSON console + TCP APDU card surface),
  `trusted-pkcs11` (host cdylib PKCS#11 shim, timeboxed spike).
- Firmware seam: feature-gated `trusted-hsm` profile in firmware/ccid-firmware that
  routes profile APDUs to the trusted dispatcher before card delegation.
- Trusted UI rendering: reuse embedded-graphics 0.8.2 + specte-render Canvas/png
  approach (small extracted component, attributed) — no new framebuffer renderer.
- Transport for demo: JSON console + raw-APDU TCP card surface (VPCD-shaped), so the
  same APDU contract can later ride CCID→PC/SC on real hardware.

## Progress log

- Hour 0–1: env inventory; cloned repos; rustup; 4 research agents completed
  (ccid-firmware-rs deep dive, specte-rs deep dive, HSM prior art, Rust/PKCS#11
  ecosystem). Baseline: `cargo check`/`cargo test` of ccid-core/ccid-protocol/
  card-interface/ccid-transport-serial = 197 tests pass (verified by agent;
  re-run logged in EVIDENCE.md).
- BLOCKERS found: no root → no pcscd/OpenSC; documented + remediated via
  python-pkcs11 against a Rust PKCS#11 shim (see INTEROPERABILITY.md).

## Final session state (2026-12-17)

All five milestones attempted. A/B complete and unit-tested; C complete at
unit level, end-to-end demo runs with UI screenshots + audit but the final
certificate failed independent DER parsing (framing/assembly boundary bug
isolated, fix documented in REPORT.md); D: companion client works, PKCS#11
shim designed-only. Cross-compile to thumbv7em-none-eabihf proven (rlib
sizes in EVIDENCE.md). Everything packaged in download/ (zip + 3 patches
+ evidence + docs).

## Where we are

See TASKS.md for the live checklist and NEXT.md for next actions.
