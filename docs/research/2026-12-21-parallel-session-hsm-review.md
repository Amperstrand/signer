# Review of a parallel session's work: HSM operations (2026-12-21)

Another agent worked on this repository and left the result outside git: a
source archive whose history holds three commits — a baseline, and two on
top of it — and two documents. None of the three is in this history. The
baseline's tree is exactly the tree of `1619bcc`, which was thirteen
commits behind `main` when this review began; no file the thirteen touched
was touched by the two.

This note records what was taken, what was changed on the way in, what was
left, and the reason for each. The code taken was re-written for this tree
and judged by this repository's gate; **the session's own tree was neither
built nor run here**, and what is said below about its code is said from
reading it. Its claim of a green gate ("169 tests, 20 stories") is
unverified. The corrected research is in [the companion
note](2026-12-21-hsm-practice-and-option-bytes.md).

## 1. What was taken

| change in the other session | verdict here | reason, and where it landed |
|---|---|---|
| a hash chain through the audit records: `prev_tag` in each, `verify_chain`, a CLI to check a log | adopted, re-written | the first half of the hardening backlog's "audit records that cannot be rewritten". Re-written: the record is read whole and strictly; the limit is stated as tests, in the story and in every page that mentions it; the simulator refuses to append one device's chain to another's log. [#16](https://github.com/Amperstrand/signer/pull/16) |
| diagnosis: the story runner's `@needs-…` check never matched, because Gherkin keeps a tag without its `@` | adopted, and seen | the same diagnosis from the same source, then seen on `main`: `python3` hidden and every story run gave `29 scenarios (28 passed, 1 failed)`, with nothing saying why. [#11](https://github.com/Amperstrand/signer/pull/11) |
| its fix: compare without the `@`; tag the `pkcs11-tool` scenarios | adopted | as it was. Six scenarios alone, one with the provider. #11 |
| that a run which left scenarios out should not pass for a whole one | its intent adopted, its design not | it wrote a ten-line skip note *over* the 499-line HSM walkthrough, which on a host without the tool replaces a committed page with a stub. Here such a run renders next to the build, leaves `docs/stories` alone, and exits 2 when asked for the pages, so `--check` cannot report a match it did not make. #11; the gate's own last step follows in [#13](https://github.com/Amperstrand/signer/pull/13) |

## 2. Found on the way, and not the session's

- **The first row of every step table was never checked.** The helper that
  reads a two-column table skipped its first row as a header, and a Gherkin
  table has none: fifteen checks in six walkthroughs were not being made,
  among them the shape of a digest signature and the subject of two issued
  certificates. All pass with the row restored.
  [#15](https://github.com/Amperstrand/signer/pull/15).
- **A selection does not go through the runner's own filter**, and a
  selection by a *feature's* name runs none of that feature's scenarios:
  cucumber parses the command line itself and its filter replaces the
  runner's. `docs/development.md` says `--name` matches features. It does
  not. Left as it is, and said here: it is a defect in how the stories are
  selected, not in what they check.

## 3. What was not taken, and why

| change in the other session | verdict | reason |
|---|---|---|
| `SignBackend::export_key`: the raw scalar of a key, for backup | not taken | [roadmap.md](../roadmap.md#2-hardware-backed-key-storage--next) sets the acceptance of the next milestone: "a host compromise cannot export the CA key". [key-storage.md](../key-storage.md) says of the backend contract: keep it unchanged. This adds to it the one method that contract must never have |
| `backup.rs`: a ChaCha20-Poly1305 blob of every key's scalar, under a key derived from a PIN; `backup-create` and `backup-restore` on the simulator's console | not taken | it moves the protection of a signing key onto a password, with hand-written HMAC and PBKDF2 ("kept local because the workspace pins sha2 0.11": [AGENTS.md](../../AGENTS.md) asks for the ecosystem's library). And it panics on a short input: the length check admits 53 bytes, then slices `[37..85]` |
| console commands `device-csr` and `attest` | not taken | they sign with `terminal.backend_mut().sign(..)` directly: no session, no review, no approval, no audit record. It is the path [AGENTS.md](../../AGENTS.md) forbids, on the simulator's console. `attest` also verifies a PIN hard-coded inside the device, and ignores the result |
| `SignBackend::set_pin` and a console `pin-setup` that takes the PIN as JSON from the host | not taken | [roadmap.md](../roadmap.md#3-firmware--runs-under-renode-the-board-is-next): a deployed device takes a PIN the user sets, on the device; the hardening backlog says "PIN entry on the device, never through the host" |
| `signer-cli ceremony init` and `ceremony verify`, `attestation verify` | not taken | each starts its own simulator, so the key that signs the ceremony log, and the PIN it sets, cease to exist when the command returns. The attestation is checked against the public key the same session read from the same device: it proves that a device agrees with itself. Its nonce is a hash of the time and the process id |
| `lifecycle.rs`: the SP 800-57 states and transitions, gating `sign_and_result` | not taken now | as pure logic it is the best-written part of the work, and its table of transitions is faithful to §7. It has nothing to act on: a key here exists for one run or one boot; a key that was never enrolled signs, so the gate is opt-in with nothing that opts in; and there is no role, screen or gesture for "suspend this key". It belongs after milestone 2. (It also answers an unknown key with `NoSession`) |
| `keystore.rs`: a flash record log over a `FlashSurface` trait; a file-backed one in the simulator | not taken | the flash map and the two-sector scheme that survives a power cut are a hardware decision, and [key-storage.md](../key-storage.md) gives the storage path to independent review. As written, `Snapshot::persist` erases and rewrites in place — its own comment says a torn checkpoint "leaves the previous… none" — while the session's spec claims the counter is "persisted across reboots and power loss". And the simulator restored a chain head from that file while its audit file began anew, so the file's first record did not say zero |
| a signing rate limit and `sign_count` in every record | not taken | nothing can set the limit: no console command, no APDU. On a clock that does not advance it refuses for good after N signatures. The window is capped at 4096 while the limit is a `u32`. The counter is not persisted, so "monotonic" would be for one power cycle |
| `chacha20poly1305` as a dependency of `trusted-core` | not taken | only the backup needed it |
| `firmware/stm32f469/src/ui.rs`; `trusted-pkcs11/src/{provider,tpclient,types}.rs`; `scripts/pkcs11/*` | not taken | not referenced by anything, so compiled by nothing: leftovers of an earlier design (a ctypes shim, `SIGNER_TTP_ADDR`). `ui.rs` is a second renderer, beside `trusted-display`, that wraps and clips review values |
| `docs/HSM_USER_STORIES_AND_WORKFLOWS.md` | not taken as written | a fair list of the gaps, with claims that are not so: "71 Rust tests" (`main` had 128), items marked shipped that are not in the tree, and facts about the chip and ST's software corrected in the companion note (§2). "Documentation describes what is; plans go in `docs/roadmap.md`" |
| `docs/secure-boot.md` | not taken as written | its standing rules are right and are kept (companion note, §3). Its danger table is wrong where it matters: a debug attach under readout protection level 1 is refused, not a mass erase; and its proposal to reuse X-CUBE-SBSFU "because the license is BSD-3" |
| hand edits to `docs/stories/*.md` | not taken | the pages are rendered by the stories, never edited |

## 4. What the session got right

The diagnosis of the tag check, which nothing here had noticed. The design of
the chain — the tag of a record over the tag before it and the record's own
line — and its tests for a changed, a removed and a reordered record. The
table of transitions between key states. The rule that development boards
stay at readout-protection level 0 and that no script programs option bytes.
And the list of gaps against HSM practice is, as a list, the right list; only
its order was wrong, for the reason in the companion note, §1.

## 5. What this review is not

It is not a security review of the session's code, most of which is not
here. It did not run that code. Nothing in either note is a decision to
change the board's protection level, and nothing was flashed: no hardware
was used, and [labgrid.md](../labgrid.md) governs as before.
