# Handover of 2026-12-30 (opencode)

> Persisted 2026-12-30 from the package another agent submitted for review
> (`signer-opencode-handover.zip`: this file, the
> [improvement status](2026-12-30-improvement-status.md) beside it, and a
> snapshot of the tree at `792c3ec`, verified identical to that commit). It
> describes `main` at `792c3ec` (2026-12-23). Since then the repository
> became public (2026-12-30) and `main` gained #29 (CI on a push to `main`
> only, never on a pull request; the Rust part of the gate on the HP's job
> VMs), #30 (the README says what the experiment proves, what was tested on
> the device and how, and what does not work) and #31 (the hosted jobs
> install the pinned toolchain). Where this document and the repository's own
> pages disagree, the pages win. Its work list is tracked as issues; the
> [folder's README](README.md) says which.

# Signer — handover prompt for the next agent (opencode)

You are taking over development of **Amperstrand/signer**, a trusted signer
prototype: a device that reads what it is asked to sign, shows it on its own
display, and signs only after a person approves it there. The host is
untrusted; there is no APPROVE instruction a host can send. It is built for
an STM32F469I-DISCO board with a touchscreen, runs today in a host simulator
and under Renode, and has booted once on the real board. It is a research
prototype, **not** an audited HSM, and must not be described as one.

This document is the whole handover. Read it once, then read the repository's
own guidance (`AGENTS.md`, `README.md`, `docs/threat-model.md`,
`docs/verification.md`, `docs/roadmap.md`) before changing anything.

---

## 1. Where the repository is

- Canonical source: <https://github.com/Amperstrand/signer>, default branch
  `main`, at commit **`792c3ec`** ("verification: the image was put back on
  2026-12-21, and a session read it there (#18)", 2026-12-23).
- This zip carries the same tree (with `.git`) under `signer/`. If you have
  network access, prefer a fresh clone; verify you are at `792c3ec` or later
  before working.
- Companion documents in this zip:
  - `IMPROVEMENT-STATUS.md` — what happened to every improvement proposal
    from earlier sessions (adopted / rejected / deferred, with reasons).
  - This file, `HANDOVER.md`.
- Toolchain: Rust **1.100.1** (pinned in `rust-toolchain.toml`), target
  `thumbv7em-none-eabihf`. License: GPL-2.0-or-later. Board support package:
  `Amperstrand/embassy-stm32f469i-disco` at tag `v0.3.0` — the board's facts
  live there, not in this repo.
- CI on `main` at `792c3ec` is green, including the `renode` job.

### State of the work (facts, from the repo's own evidence pages)

- **149 Rust tests + 34 story scenarios (304 steps)** pass in the gate; the
  "Total" line of `docs/verification.md` is tool-checked
  (`scripts/test-count.py`) and the gate fails if it disagrees.
- The Renode lane: blink smoke, 51 firmware checks + 5 image-without-PIN
  checks, and a serial self-test.
- The board (one F469I-DISCO, owner-authorized windows): booted 2026-12-20
  (the 27 checks that need no finger; `touch: true` in the boot line), panel
  photographed on 2026-12-21 (34/34, 20 scenarios skipped by name — no
  finger has ever tapped), image read back from the board 2026-12-21.
- Applications live today: CA (CSR in → review → X.509 out, OpenSSL-verified),
  digest signing, firmware-release manifests, Nostr events (NIP-01, BIP340,
  device-computed event ID), a read-only PKCS#11 2.40 module that
  `pkcs11-tool`, OpenSSL's provider and `cryptoki` already use, a hash-chained
  audit log with `signer-cli audit verify`.
- Open GitHub issues: **#12**, **#20**, **#24**, **#7** (see the work list).

## 2. Non-negotiable rules

### 2.1 The board (this is the owner's standing instruction)

**Never flash, program, or test anything that could lock us out of the
development board.** Concretely:

- No option bytes. No RDP level changes, no PCROP, no write protection, no
  secure-boot fuses, no `BOOT0` games. Development boards stay at readout
  protection **level 0**. No script in this repository programs option bytes,
  and the gate does not touch them.
- Secure boot and bootloader work is **research and documentation only**
  (the research of 2026-12-21 already compares MCUboot, embassy-boot and
  Specter's scheme). Never wire a bootloader into a board image without an
  explicit owner decision.
- **No live hardware at all without an owner-authorized hardware window and
  a labgrid lease** (`docs/labgrid.md`, `AGENTS.md` §Labgrid). If you have no
  such window, you work on the host, in the simulator, and under Renode.
  `scripts/labgrid-status.sh` is read-only and safe to run.
- Never enable `test-touch` or `test-auto-approve` in a board image; the gate
  refuses them.

### 2.2 The gate

Run `./scripts/test.sh` before you claim anything. It checks formatting,
clippy `-D warnings`, all host tests, the user stories (which run the real
tools), the STM32F469 target check, both firmware shapes, the end-to-end
demo, and that `docs/stories/` matches a fresh run. CI runs the same script
plus the Renode jobs. Quote counts and output from a real run, never from
memory or expectation.

### 2.3 The invariants (from `AGENTS.md` — read the file for the full list)

- The host may not approve. There is no APPROVE APDU, and no signing path may
  bypass `Terminal` or the backend trait.
- Approval is bound to app, key, mechanism, content hash and payload; a
  changed request needs fresh approval; reject/cancel are terminal and never
  sign.
- The terminal builds the authoritative bytes for content-aware operations; a
  digest-only operation is labeled DIGEST ONLY and never silently becomes
  content-aware.
- Everything a user reads goes through `trusted-display`: wrap and page, never
  clip a value or drop a field.
- Do not log keys, PINs or request content.
- Documentation describes what **is**; plans go in `docs/roadmap.md`. Never
  edit `docs/stories/*.md` by hand — change the software or the story, then
  run `scripts/story-docs.sh`.
- Do not call a key hardware-backed until the storage path is implemented and
  independently reviewed.

### 2.4 Coordination

The repository is developed under Amperstrand Ops fleet coordination
(<https://github.com/Amperstrand/amperstrand-ops>): check session/PR/branch
ownership before starting (issue #12 is linked to Ops #162), use an isolated
worktree, do not duplicate active lanes, and report evidence tiers (host /
Renode / board / owner-confirmed) without claiming success from a merge alone.

## 3. The work list, in priority order

Everything below is software-only unless marked otherwise, and each item says
where the repo already documents it. Items P0-3 to P0-6 and P1-5 to P1-7 come
from a reviewed proposal set written on 2026-12-24 (after the last commit) —
none of them is implemented yet in `main`; the checks that established that
are recorded in `IMPROVEMENT-STATUS.md` §5. Work top to bottom; finish and
land one before the next where you can. **For each item: write the failing
test first, fix it, run the full gate, update the docs that describe the
behaviour, and open a PR that says what it proves and how that was seen.**

### P0 — issue #20: the soak's intermittent PIN loss (bug)

"Ten rounds of signing more on the same device" ended on round 9 with
`committing 02: 6982` — the PIN state lost after fourteen signatures. 1
failure in 3 runs so far; two other runs passed (latest: signer #18's Renode
job on `ac897c9`, 2026-12-23). Issue:
<https://github.com/Amperstrand/signer/issues/20>. Lane:
`tests/hardware/renode/soak.py` via `scripts/renode-firmware.sh`.

What to do: reproduce under Renode with debug logging; measure the failure
rate; instrument the device's audit record and console at the moment of the
refusal; find which APDU, in which round, lost the login. Three hypotheses
already in the repo's own documents — check them in this order:

1. **The Renode UART model drops bytes that arrive while the device is
   transmitting.** This is a known, documented artifact
   (`docs/research/2026-12-20-parallel-session-review.md`, "What Renode
   showed"; roadmap "Settle the receive question"). On the real board
   (2026-12-20) a line sent while the device transmitted **was** received
   whole, so this may be an emulator artifact — but it must be shown, not
   assumed, for this failure.
2. **The session timeout.** `SESSION_TIMEOUT_MS = 120_000`
   (`crates/trusted-core/src/authz.rs`); the timeout ends a session **and
   takes the PIN with it** (`signer-firmware` unit tests). Under Renode's
   timers (10 MHz where the firmware expects 16 MHz — same research note) a
   slow round could in principle cross the timeout. Check the round's
   elapsed device time at the failure.
3. **A genuine state-machine bug** — e.g. login state lost across the
   logout/refusal/login cycle that every soak round ends with, after enough
   repetitions.

Deliverable: a root cause with evidence, a regression test that failed
before the fix (or, if it is the emulator's UART model, a host-side test of
the suspected seam plus a documented Renode limitation), and the fix. Do not
close it as "flaky" on a passing rerun.

### P0 — issue #24: the board runbook's day image predates the audit chain

The runbook's day image is older than main's harness, so 3 of its 34 checks
fail — a consistency defect in the evidence lane, not in the device. Issue:
<https://github.com/Amperstrand/signer/issues/24>. Fix the runbook/harness
mismatch on the host; note in `docs/verification.md` what still needs a board
window (re-flashing the newer image is hardware work — leave it as a listed
prerequisite, do not do it).

### P0 — the random generator's swallowed errors (small, self-contained)

`docs/research/2026-12-21-hsm-practice-and-option-bytes.md` §2.5: the
firmware's blocking RNG read (`Rng::fill_bytes`, used directly in
`firmware/stm32f469/src/board.rs`) resets the generator when an error flag is
set and carries on **without a word said** — no audit record, no continuous
comparison of each word with the last (the FIPS-style test the F4 manual
leaves to software). The device's key is made from this generator at every
boot, so this is worth doing before anything else touches key generation:

- Wrap the blocking path: compare each word with the last (the manual's
  continuous test), count generator resets, refuse key creation when the
  reset count exceeds a bound or a comparison fails.
- Emit one audit record at key creation: generator provenance, reset count,
  test result.
- Mirror the wrapper in the simulator; fault-injection test (a wrapper fed a
  repeated word must refuse); a story shows a key created with a
  healthy-generator record; add the Renode check.

### P0 — the audit chain's head becomes a contract (host side, now)

`signer-cli audit verify` prints a head tag today and the threat model says
the auditor keeps it — make that a contract instead of a convention, while
the device-side home stays roadmap work (see P2):

- `signer-cli audit verify --expect-head <tag>` fails when the log's head
  differs from the auditor's recorded expectation (log truncation at the end
  detected — the gap the threat model names).
- `signer-cli audit export` re-prints the head tag for the auditor's records
  in the same command's output.
- Story: a log truncated at its end is refused by `--expect-head`.

### P0 — malformed input fails closed, never panics (convention + fuzz pass)

Every parser that reads host- or card-supplied lengths (audit records, APDU
frames, firmware manifests, any TLV) must walk a cursor with a
remaining-length check before every slice and return an explicit error —
never a panic. The motivating bug class (a length field that decodes past
its buffer, `[37..85]` of 53 bytes) was found in reviewed parallel-session
code and verified real; the tree's own parsers need the same proof:

- Add the convention note to `AGENTS.md` or `docs/development.md`.
- A round-trip + structured-malformation pass (truncated, length-larger-
  than-buffer, deeply nested) over the existing parsers, in the gate or
  `cargo test --workspace`. No panic, every case an explicit error; state
  what it found, per file.

### P0 — a check that cannot run must say so, not report a verdict

`scripts/trusted/demo_cert_issue.py` (around line 440) still does
`try: import secp256k1 … except: results["nostr_signature_valid"] = False` —
**a missing verification library is reported as an invalid signature**, the
demo exits 1, and the JSON reader sees a security verdict that is really an
environment gap. (Confirmed on a host without the module; with it, all 51
checks pass.) Fix the demo — and any check with an optional dependency — to
separate "could not verify" from "verified false": skip loudly with the
reason, distinct result keys, exit non-zero only on real failures.

### P1 — issue #12: content-aware key policy (security hardening)

The core open security item, software-only, and the biggest single item
before milestone 2. Prove that the untrusted host cannot turn the semantic CA
key into a generic digest-signing oracle, and that an approved request is
faithfully shown on the trusted display. The issue's own acceptance criteria:
<https://github.com/Amperstrand/signer/issues/12>.

1. Trace every application/transport signing entry through `Terminal` and the
   backend; document the actual key/app/mechanism matrix.
2. If CA and opaque digest operations can use the same semantic key today,
   introduce explicit device-owned **key roles** and deny unauthorized
   combinations (a CA key must not sign opaque digests unless a policy says
   so, and the refusal must be visible on the device and in the audit log).
3. Regression tests: unauthorized CA-key digest, cross-app/key/mechanism,
   unsupported policy — each ending in a refusal with no signature, as the
   stories do it.
4. Review and fix the documented early-approval/display limitations (the
   threat model's gaps section lists the host-page-race and truncation
   items).
5. Verify with OpenSSL and the PKCS#11 client tooling; update
   `docs/threat-model.md`, `docs/verification.md`, `docs/pkcs11.md` and
   `docs/key-storage.md` to match tested behaviour.
6. A reviewed PR with green gates and failure-first tests, stating residuals
   explicitly.

### P1 — small evidence-freshness fix

`docs/verification.md` line 3 says "Last host run: 2026-12-21, Rust 1.99.0",
but the toolchain moved to 1.100.1 on 2026-12-21 (`f98e245`) and CI has run
green on it since. Refresh that line from your own host run and keep the
rule: quote from a run.

### P2 — the audit chain's head needs a home (device side)

The device-side half of the head-anchor item: a **reserved flash sector**
holding the head tag — a normal flash-sector write in the firmware, decided
against the flash map. This is **not** an option-bytes change; it does not
touch readout protection, and it must not. Design it in `docs/key-storage.md`'s
style first (the storage path is explicitly reserved for independent review),
implement behind it, and keep the simulator's auditor-side head-keeping
working. The natural vehicle is the keystore record format below.

### P2 — milestone 2, the hardware-backed key (the big one, needs a decision)

The roadmap's next milestone makes the private key non-extractable. Options
in `docs/key-storage.md`; the option-bytes research weighs toward:

- **Option B — JavaCard applet** (the project's original goal: Satochip /
  IsoApplet over ISO 7816, `SignBackend` speaking APDUs; PIN and try-counter
  live on the card), or
- **Option C — external secure element** with a reviewed Rust driver.

Option A (STM32 flash + RDP/PCROP) is weighed down by the research: SRAM
stays readable under level 1, the level can be glitched down, and level 2 is
permanent — if the owner still wants it, it is a decision for the owner, and
**level 2 is never flashed** (see §2.1). The milestone in three parts:

1. **Decision memo first** — `docs/key-storage.md` gains a "Decision"
   section, owner-approvable: one page of arithmetic per option (what each
   protects against: host compromise, board theft, glitch equipment,
   supply chain; costs; recommendation), citing the research note's chip
   facts, not re-deriving them.
2. **Finish `trusted-satochip` to the milestone's acceptance**: key
   generation and P-256 signing on the card over ISO 7816 through the
   existing APDU layer; the backend holds no scalar, ever; the secure
   channel the card requires; the mock feature drives the same stories with
   no card attached. The backend contract is untouched. The crate already
   has the Nostr APDU layer (`INS 0x7C` P2=1 bypass, `INS 0x7B` sign) and a
   `SatochipNostrBackend` adapter with a mock card test; next per
   `docs/satochip-nostr.md`: add the two commands to the Rust client in
   `specte-rs` and implement the card trait. A secp256k1 backend that is not
   host-only is the prerequisite for a Nostr key on the device.
3. **Keystore record format, software-lane demonstration**: the
   `FlashSurface` seam (read/program/erase, program-only-clears) with an
   in-memory implementation for tests and a file-backed one for the
   simulator; an append-only, integrity-tagged record log with compaction
   and **torn-write safety** (the rejected version erased and rewrote in
   place — do not repeat that); cursor+remaining parsing per the P0
   convention; no secrets in this lane, and say so on the page. Story: state
   persists, the simulator "reboots" on the same surface, counters stay
   monotonic. This is also the vehicle for the chain-head anchor (P2 above)
   and, later, lifecycle records.

Acceptance (unchanged): key material never appears in host memory or logs; a
host compromise cannot export the CA key; independent review of the storage
path. Until then, never describe the device as hardware-backed.

### P2 — key lifecycle, ceremony, attestation (design notes now, build after milestone 2)

- **SP 800-57 §7 key lifecycle states** in `trusted-core` (pure, no_std,
  testable transition table — the rejected session's version was "the
  best-written part" and needs no redesign, only an enforcement point): state
  lives **with the key** (card or stored record), a non-Active key refuses at
  the same layer that refuses a missing approval, transitions are
  device-side gestures a person performs, one audit record each. Stories:
  suspend → sign refused → resume; compromise needs a reason and is
  irreversible; lineage survives a restart.
- **Ceremony protocol sketch** (`docs/ceremony.md`): a protocol with a
  **running** device (supervisor-attached, Renode-ready — never a command
  that spawns and kills its own simulator), every signing step a real
  session with review and approval, the PIN set on the device, witness slots
  (two countersignatures over the final digest, verified offline). Write the
  document and story outline; implementation waits for a persistent key and
  device-side PIN entry.
- **Attestation sketch**: the statement is the **content of a signing
  session** (nonce, inventory, boot state — what the person reviews and
  approves), verified against the issuer chain, never against a key the same
  process just read off the device. Boot-state fields keep provenance labels.

### P3 — hardening backlog (as capacity allows)

- **Idle timeout** that deauthenticates an abandoned session (threat model
  §4: "a host that disappears without logging out leaves the card unlocked;
  there is no idle timeout" — still true today). Fake clock in the
  simulator; a story shows the lock.
- **Secure messaging** on the APDU surface: ECDH-ephemeral session keys
  bound to the session id, AES-GCM wrapping of command/response, a config
  bit that refuses plaintext when enabled.
- **Anti-rollback / monotonic counter** for release signatures (the backup
  domain's 20 registers / 80 bytes per RM0386; Renode-testable before the
  board).
- **`cargo-deny` / advisory pinning** in CI: the gate is already exceptional;
  supply-chain checks are the one conventional piece it lacks.

### P3 — ecosystem and product surface (pick up when the above is done)

- PKCS#11 next steps (`docs/pkcs11.md`): upstream the two small gaps to
  `native-pkcs11` (public key `CKA_VERIFY`, exit-safe tracing) instead of
  carrying replacements; then a `cmu`-like `signer-hsm` teaching CLI on
  `cryptoki`.
- The USB transport decision is already made and written
  (`docs/research/2026-12-20-usb-ccid-transport.md`): the CCID device class
  is in `embassy-usb` **0.7.0**, so the BSP moves to 0.7.0 first, then the
  firmware gains its third shape — the card behind the CCID class — proven
  against pcscd on the Renode USB/IP lane with no board.
- NIP-46 keyless bridge (design note `docs/nip46.md`; the bridge holds no key
  and cannot approve).
- OpenPGP signer (`docs/openpgp.md`; a separate application that must not
  reuse the CA parser).
- A wall clock from the RTC; the PIN's deployment shape (set on the device at
  personalization, stored with the key, never a build-time knob in a shipped
  image) — both are roadmap items with their own constraints.
- **Independent security review checkpoint** before any production CA use —
  already the backlog's last line; the decision memo and the storage-path
  review are its inputs.

### Hardware-window item (not for an unattended session)

Issue #7 — a person's taps on the panel and eyes on what it shows — needs an
owner-authorized hardware window with a person at the board. Do not attempt
it unattended; just keep the session script ready
(`tests/hardware/renode/console.py --no-renode --port <ST-Link serial>`).

## 4. What NOT to do (already reviewed and rejected)

Earlier sessions proposed work that the repository reviewed and **declined,
with reasons** — read `docs/research/2026-12-21-parallel-session-hsm-review.md`
and `IMPROVEMENT-STATUS.md` before re-proposing any of it:

- `SignBackend::export_key`, and any backup that wraps key scalars in a
  password-derived blob: the next milestone's acceptance is that a host
  compromise cannot export the CA key. The backend contract stays unchanged.
- Console commands that sign directly (`device-csr`, `attest`): they bypass
  `Terminal`'s session/review/approval/audit. No signing path around
  `Terminal`.
- PIN set from the host (`set_pin`/`pin-setup` as console JSON): the PIN is
  set on the device or not at all.
- Ceremony/attestation CLIs that start their own simulator: the key and PIN
  cease to exist when the command returns; an attestation checked against a
  public key the same session read from the same device proves nothing.
- A signing rate limit nothing can configure, and counters that are not
  persisted: "monotonic" for one power cycle is not monotonic.
- A flash keystore whose snapshot erase-and-rewrite can tear on power loss
  while claiming to survive it.
- Anything that programs option bytes, and any bootloader change flashed to
  the board (see §2.1).
- Also: the SP 800-57 key lifecycle table, RBAC roles, M-of-N, and ceremonies
  are **deferred, not rejected** — they all presuppose a key that outlives a
  boot (milestone 2). Don't build them against a device that stops existing
  when the command returns.

## 5. How to finish

- One concern per PR, its own gate run, numbers quoted from the run.
- Update the doc that owns the behaviour you changed, and the story that
  shows it (`scripts/story-docs.sh`).
- Say what is **not** proven next to what is — that is the house style, and
  it is what makes this repository trustworthy.
- If you cannot finish an item, leave the repo green, write what you found
  in the issue, and say exactly where you stopped.
