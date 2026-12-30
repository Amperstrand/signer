# Agent notes

This is a security-sensitive signer. Read `README.md`,
`docs/threat-model.md`, and `docs/verification.md` before changing code.

## The board

This project runs on the STM32F469I-DISCO, and **the board's facts live once, in the
BSP** — `Amperstrand/embassy-stm32f469i-disco`, at the tag `v0.3.0` (`2ff1f2a`): its
pins, the panels and their timing, the known issues, the clock pitfalls, the Renode
platform, the HIL contract, the camera bench, the evidence ledger. The map of where
each fact is: [the handbook's board page](https://github.com/Amperstrand/hackathon-tooling/blob/main/docs/handbook/board-stm32f469i-disco.md). What this project uses: `firmware/stm32f469`, the `panel` feature: `DisplayCtrl::try_new` with `BoardHint::ForceNt35510`.
A fact learned about the board is filed on the BSP first and linked from here. Where
this file still states board lore, it is this project's own experience of it — the
canonical text is the BSP's.

## Fleet coordination (Amperstrand Ops)

- Use [Amperstrand/amperstrand-ops](https://github.com/Amperstrand/amperstrand-ops)
  as the fleet coordination and unattended-session queue, not a second
  signer-specific scheduler. Signer owns its issues, PRs, code, gates and
  evidence. Read Ops `docs/SESSION-CHARTER.md`, `docs/RESEARCH-PLAYBOOK.md`
  and (for HIL) `docs/HIL-LOOP.md` before taking a lane.
- First session: [Ops #162](https://github.com/Amperstrand/amperstrand-ops/issues/162),
  linked to signer #12. Check current session/PR/branch ownership and
  capacity before starting. Existing interactive OpenCode and Hermes
  sessions may continue; coordinate through the same claims, issues and
  handoffs. Use an isolated worktree; do not duplicate active work or
  infer a free resource from stale/missing state.
- Fleet visibility uses the canonical registry (Ops #159 / PR #160)
  and shared evidence work (Ops #156 / PR #158); verify actual landing
  before asserting integration. Keep project-specific evidence here and
  send only provenance-linked, redacted read-only status to Ops. No
  parallel registry, queue, dashboard or automatic dispatch.
- Report exact candidate revision, gate commands and actual results,
  evidence tier (host/simulator, emulated firmware, physical board,
  owner-confirmed UI, actual key backend), limitations and follow-up.
  Distinguish unknown/not-run from success. Test output is not hardware
  evidence. Verify actual merged PR and matching green gates before
  closing evidence-based trackers; don't claim success from a merge
  command or proposal.
- For unattended work, use the existing Ops session charter and queue
  convention, update state only on actual pickup/completion, and persist
  handoffs in the owning repositories. No live hardware unless an
  owner-authorized window and canonical labgrid lease permit it (see
  Labgrid below); no real keys or secrets in evidence. Never enable
  test-only approval features on a board. Assess release and audit risk
  separately; signer is a research prototype, not an audited HSM.

## Gate

Run `./scripts/test.sh` before pushing. It checks formatting, clippy
(`-D warnings`), all host tests, the user stories (which run the real tools),
the STM32F469 target check, the firmware images in both shapes (built
with a PIN made for the run: without one the card is compiled out) and
that neither carries a test feature, that an image built without a PIN
carries no curve code, the firmware's console on the host, the end-to-end
demo (OpenSSL + digest + firmware manifest), and that the walkthrough pages
in `docs/stories/` match a fresh run. A check of the demo that cannot run,
because the library that verifies is not installed, says so on stderr and
in its results and does not fail the gate; one that verified false does
(`docs/verification.md`, "What the demo proves").

CI runs on a push to `main`, and by hand; never on a pull request. The
repository is public and has runners of its own: a pull request runs its
own copy of the workflow, so a PR-triggered job on a self-hosted runner
would run a stranger's code on them. A pull request carries its evidence
in its body: the gate, quoted from a real run. CI has four jobs. `rust`
runs every cargo line of the gate, in the gate's order, on the HP's job
VMs (`runs-on: [self-hosted, ci-jobvm, rust]`: a kind of VM, never a
machine). `host` runs the gate itself, `./scripts/test.sh`, `renode`
runs `scripts/renode-smoke.sh`, `scripts/renode-firmware.sh` and
`scripts/renode-serial.sh`, and `supply-chain` runs `cargo deny check`
against `deny.toml` (advisories, licences, sources:
`docs/development.md`, "The supply-chain check"), all three on GitHub's
hosted runners; the Renode and the advisory database are fetched by the
job, and they stay hosted because the VM kind has no sudo, no PyPI, no
Go and no cargo-deny. Quote their result only from a run.

A change to what judges the work (`scripts/test.sh`,
`scripts/gate-checks.sh`, `scripts/test-gate-checks.sh`,
`scripts/story-docs.sh`, `scripts/test-count.py`) is a commit of its own,
saying what it now catches and how that was seen: not a line slipped in
with the change it is meant to catch. Numbers that a page states about the
build come from a tool, never from a note; the count of tests does.

## Invariants

- The host is untrusted. It may send bytes, request a review, reject/cancel,
  and fetch a result. It may **not** approve. There is no APPROVE APDU.
- The terminal builds the authoritative bytes to be signed for content-aware
  applications. A digest-only operation is labeled DIGEST ONLY and never
  silently becomes content-aware.
- Approval is bound to app, key, mechanism, content hash, and payload. A
  changed request requires fresh approval.
- Reject/cancel are terminal and never produce a signature.
- A parser of host or card bytes walks a cursor and checks what remains
  before every slice, and sets nothing aside to a size a length names before
  the bytes arrive: a length that does not fit is an explicit error, never a
  panic (`docs/development.md`, "Parsing untrusted bytes").
- A result is bound to the exact completed session; cleanup or a new session
  clears it, buffer and all (`trusted-card`'s soak counts the heap to keep
  it so).
- `TT_PUBKEY` needs no PIN, so it returns public points only and changes
  nothing. `TT_DEAUTH` is the one host instruction that touches the PIN
  state, and it only clears it: a logout must reach the device.
- Do not add a signing path that bypasses `Terminal` or the backend trait.
- Everything a user must read goes through `trusted-display`. It wraps and
  pages text; never clip a review value or drop a field to make it fit.
  A character outside printable ASCII is shown as `?`, never dropped.
- A tap is made on the page the finger went down on (`trusted-display`'s
  `Pointer`): the host can change the page at any moment, and a finger that
  was down when it changed taps nothing until it is lifted. Never feed an
  action to the card from a touch by another route.
- Nostr: the device computes the event ID; `id` and `sig` are rejected in
  the input; the event `pubkey` must equal the device key; the policy is
  device configuration, not a host parameter.
- PKCS#11: `trusted-pkcs11` is a thin adapter on `native-pkcs11`. It signs
  a 32-byte digest, once per operation, only after the device verifies the
  PIN, and returns the raw `r || s` of PKCS#11 v2.40 section 2.3.1. It
  auto-approves only in the simulator (`--auto-approve`). Never enable
  auto-approve in a hardware signer build; PKCS#11 has no interactive
  approval, so a real deployment needs a policy that fits that model.
- Do not log keys, PINs, or request content. Audit fields are typed and
  static; no free-text from the request.

## Adding an application

1. Add an `AppId` code and an `Application` implementation.
2. Parse strictly and boundedly; reject unknown fields, non-canonical DER,
  and oversized input.
3. Build the authoritative payload in `review()`; do not sign host-supplied
  bytes unless the UI explicitly says DIGEST ONLY.
4. Add unit tests (good, malformed, policy, signature), a simulator
   integration test, and a user story in `crates/signer-stories/features/`
   that asserts on the device's audit log and ends in a refusal as well as a
   success.
5. Update `docs/apdu.md`, `docs/architecture.md`, and
   `docs/verification.md`; add a demo scenario if the flow is user-visible;
   run `scripts/story-docs.sh` and read the walkthrough page it wrote.

## Libraries and tooling

- Prefer a library or tool the ecosystem already uses over a first-party
  equivalent, and say why in the code or docs when you do not.
- Check a dependency's license against GPL-2.0-or-later before adding it.
  Source-available licenses such as BSL-1.1 are not compatible.
- Test interoperability with the real tools, not only with first-party
  code: `pkcs11-tool`, OpenSSL's PKCS#11 provider, the `cryptoki` client.
- Settle behaviour questions against a specification or a reference
  implementation (SoftHSMv2 for PKCS#11), not against memory. The module's
  ECDSA encoding was once "fixed" to DER on a false recollection.
- Record what was chosen, and what was rejected, in `docs/research/`.

## Documentation

- Documentation describes what is; plans go in `docs/roadmap.md`.
- When behaviour a user sees changes, the story that shows it changes with
  it, and `scripts/story-docs.sh` refreshes `docs/stories/`.
- Explain a workflow once, in the walkthrough that runs it, and link to it
  from elsewhere rather than repeating it.
- Say what is not proven next to what is.

## Labgrid

- `scripts/labgrid-status.sh` is read-only. Do not acquire a place, flash,
  power-cycle, or open a console without an owner-authorized hardware window.
- `stm32-ccid` is the F469 CCID/ST-Link seat; `f469-specter-film` is the
  display/camera seat and may be held by another bench. See
  `docs/labgrid.md`.
- When a window is given: the bring-up order is in `firmware/README.md`, and
  the session to run on the board is `tests/hardware/renode/console.py
  --no-renode --port <the ST-Link's serial port>`, with the taps made by a
  person. `SIGNER_PIN` must be the PIN the image was built with: the third
  wrong PIN locks the device until a reset. Record what it printed in
  `docs/verification.md`, with the board revision and the image's hash.

## Claims

- Host tests and the TCP simulator prove logic and protocol, not hardware.
- `cargo build -p signer-firmware --target thumbv7em-none-eabihf` proves
  the blink binary links; it does not prove the board boots.
- The simulator's pictures are drawn by `trusted-display`, the code that
  will drive the panel. They prove the layout and the touch zones, not that
  the panel shows them.
- Under Renode the firmware image boots, answers its console, approves on
  a tap fed over that console, and signs. That proves the firmware's logic
  on an emulated chip: not the panel, the touch controller, the SDRAM, the
  USB, or the board.
- On the board (2026-12-20, one F469I-DISCO, a window the owner granted):
  the image boots, says its boot line with `touch: true`, and the 27
  checks of the session that need no finger pass; a line sent while the
  device transmits is received there. No finger has tapped and no eye has
  seen the panel: those are tested where the primitives live, in the BSP's
  HIL, not re-tested here.
- On the board (2026-12-21, the same board): the panel shows the pages
  `trusted-display` draws — Ready, the three reviews, Rejected — with
  every field on the page and the long values wrapped; photographed by the
  bench camera, not judged by a person (`docs/verification.md`). The
  session with no finger passes 34 of 34, 20 skipped by name. Still no
  finger: no tap, no page past the first of a review, no signature.
- Nothing with `test-touch` or `test-auto-approve` in it is an image for a
  board. The gate refuses both.
- Do not call a key hardware-backed until the storage path is implemented
  and independently reviewed (see `docs/key-storage.md`).
- Do not commit disposable keys or `build/evidence/`; it is ignored because
  the demo writes a private key there.
- The pages in `docs/stories/` are rendered by the user stories. Never edit
  one by hand: change the software or the story, then run
  `scripts/story-docs.sh`.
- Quote test and scenario counts, command lines and output from a real run.

## License

GPL-2.0-or-later. Keep new first-party crates under the same license unless
the owner explicitly decides otherwise.
