# Improvement proposals: status as of 2026-12-30

> Persisted 2026-12-30 from the same package as the
> [handover](2026-12-30-opencode-handover.md), which says what `main` has
> done since. Every "not implemented" claim below was checked against
> `main` on 2026-12-30 and held; the lane that checked it is the one that
> filed the work list as issues ([folder README](README.md)).

# Improvement proposals — implementation status

Status of every improvement proposal from earlier sessions, checked against
the live repository (<https://github.com/Amperstrand/signer>, `main` @
`792c3ec`, 2026-12-23, CI green). The repository itself documents this
history in `docs/research/2026-12-20-parallel-session-review.md` and
`docs/research/2026-12-21-parallel-session-hsm-review.md`; this file
consolidates it and adds what is still open.

## 1. Adopted — implemented and merged

| Proposal | Landed as | Notes |
|---|---|---|
| Hash-chained audit records (`prev_tag` per record, chain verification, offline check CLI) | PR #16 (`db9e8dd`) | Re-written on the way in: strict whole-record parsing, the limit stated as tests and in the walkthrough, the simulator refuses to append one device's chain to another's log. Now `signer-cli audit verify` + the "Verify the audit log" story (5 scenarios). |
| Story runner's `@needs-…` tag check never matched (Gherkin keeps tags without `@`) — diagnosis and fix | PR #11 (`0589b21`) | Same diagnosis found independently on main; scenarios tagged, six `pkcs11-tool` scenarios included again. |
| A run that leaves scenarios out must not pass as whole, and must not rewrite walkthrough pages from a partial run | PR #13 (`eff7ac4`) | Rendered next to the build, `docs/stories` left alone, exit 2 when pages were asked for — `--check` cannot report a match it did not make. |
| Every row of a step table is checked (first row was skipped as a "header") | PR #15 (`cc6ca59`) | Fifteen checks in six walkthroughs restored; each walkthrough now shows one check fewer than its table has rows — counted. |
| Audit log lines must be valid JSON (was `"key_id":none` outside quotes) | merged 2026-12-20 | `AuditEvent::to_json_line` in `trusted-core`; parsed by `serde_json` in a unit test. |
| `TT_PUBKEY` (`80 5B`) — public keys without the PIN | merged 2026-12-20 | Strict shape; secp256k1 is the x-only coordinate; exposure decision written into the threat model (A15). |
| `TT_DEAUTH` (`80 5C`) — host ends its login, logout reaches the device | merged 2026-12-20 | Moved into `Terminal::deauthenticate` with an audit record; PKCS#11 module sends it from every path that ends a login. |
| `CKM_ECDSA` must take any-length input (leftmost-bits reduction) | merged 2026-12-20 | Settled against PKCS#11 v2.40 §2.3.6 and measured against SoftHSMv2; 20- and 64-byte hashes now sign and verify. |
| Fork-safe PKCS#11 module (a forked child forgets, answers `CKR_CRYPTOKI_NOT_INITIALIZED`) | merged 2026-12-20 | `pkcs11-tool --test-fork` runs in the HSM-tooling story. |
| Renode soak lane ("what shows only with time") | PR #23 (`ce3bf25`) | `tests/hardware/renode/soak.py`; 150 rounds measured: 878 s, 150 digests, 50 certs, 50 manifests, device state unchanged. This is the lane that later found issue #20. |
| Board runbook: nobody at the board (`--touch none`), retry for an answer that lost a byte | PR #5 (`148ade1`) | 27 finger-free checks on the real board 2026-12-20. |

**Verdict: the "quick wins / core hygiene" parts of the earlier Phase 1–3
plan were adopted, re-written to the repository's own standards, and are
merged with green CI.**

## 2. Reviewed and rejected — do not re-propose as-is

All documented with reasons in
`docs/research/2026-12-21-parallel-session-hsm-review.md` §3:

- `SignBackend::export_key` — adds the one method the backend contract must
  never have; the next milestone's acceptance is that a host compromise
  cannot export the CA key.
- `backup.rs` (ChaCha20-Poly1305 blob of every key scalar under a
  PIN-derived key) — moves key protection onto a password, hand-written
  HMAC/PBKDF2, and panics on a 53-byte input.
- Console `device-csr` / `attest` — sign through the backend directly: no
  session, no review, no approval, no audit record.
- `SignBackend::set_pin` + `pin-setup` taking the PIN as JSON from the host —
  the PIN is set on the device or not at all (roadmap, hardening backlog).
- `signer-cli ceremony init/verify`, `attestation verify` — each starts its
  own simulator, so the key and PIN cease to exist when the command returns;
  the attestation is checked against a public key the same session read from
  the same device.
- Signing rate limit + `sign_count` — nothing can set the limit; on a
  non-advancing clock it refuses for good after N; the counter is not
  persisted, so "monotonic" meant one power cycle.
- `keystore.rs` flash record log — a hardware decision reserved for
  `docs/key-storage.md`; its `Snapshot::persist` erases and rewrites in place
  (torn-write hazard) while claiming to survive power loss.
- `docs/HSM_USER_STORIES_AND_WORKFLOWS.md` — right list of gaps, wrong
  claims ("71 Rust tests" where main had 128; items marked shipped that were
  not in the tree; chip facts corrected in the companion research note:
  unique-ID address, RDP mass-erase semantics, X-CUBE-SBSFU's licence is
  SLA0048 not BSD-3, the F4 RNG has no NIST-configurable monitors).
- `docs/secure-boot.md` — its standing rules were kept (research note §3:
  dev boards stay at level 0, no script programs option bytes); its danger
  table was wrong where it mattered.

## 3. Deferred — gated on milestone 2 (hardware-backed key storage)

Deliberately not implemented yet, because each presupposes a key that
outlives a boot — building them against a device that stops existing when
the command returns would prove nothing (`docs/research/2026-12-21-hsm-practice-and-option-bytes.md` §1):

- SP 800-57 §7 key lifecycle states and transitions (the rejected
  `lifecycle.rs` was judged "the best-written part of the work"; it belongs
  after milestone 2, with a role, screen and gesture for "suspend this key").
- Roles: security officer / operator / auditor (RBAC).
- Key ceremony (entropy, PIN, policy, identity).
- Backup and restore onto another unit.
- Attestation of a key inventory.
- M-of-N quorum / Shamir split.

## 4. Still open — the actual TODO list

Open GitHub issues on `main`:

| Issue | What | Software-only? |
|---|---|---|
| [#20](https://github.com/Amperstrand/signer/issues/20) | Renode soak failed once in 3 runs: round 9, `committing 02: 6982`, PIN state lost after 14 signatures. Root cause + regression test + fix needed. | yes (Renode lane) |
| [#24](https://github.com/Amperstrand/signer/issues/24) | Board runbook's day image predates the audit chain; 3 of 34 checks fail with main's harness. | yes (re-flashing the board is not) |
| [#12](https://github.com/Amperstrand/signer/issues/12) | Content-aware key policy and complete local review: key roles, no CA-key digest oracle, regression tests, threat-model/verification doc updates. | yes |
| [#7](https://github.com/Amperstrand/signer/issues/7) | On the board, with a person: the tap checks and eyes on the panel. | no — owner-authorized hardware window |

Backlog items documented in `docs/roadmap.md` with no issue yet: the RNG's
swallowed error flags and missing continuous comparison (research §2.5);
the audit chain head's reserved-flash home; milestone 2 itself (Option B
JavaCard or C secure element; the Satochip Nostr client stepping stones are
already merged with a mock card); the `embassy-usb` 0.7.0 CCID transport;
NIP-46 bridge; OpenPGP; secure messaging; the RTC wall clock; the PIN's
deployment shape; the `cmu`-like teaching CLI; upstream gaps to
`native-pkcs11`.

## 5. The 2026-12-24 proposal set — verified unimplemented

`PROPOSED-IMPROVEMENTS.md` (written 2026-12-24, with
`REVIEW-signer-main-2.md` and `IMPROVE-PROMPT-2.md`) is the most recent
improvement-proposal set. It was written **after** the last commit on
`main` (`792c3ec`, 2026-12-23), so nothing in it could have landed — and
today's check of the live tree confirms none of it has. Evidence, per item:

| Proposal | Check against `main` @ `792c3ec` | Status |
|---|---|---|
| P0-1 RNG continuous test, reset count, audit record | `firmware/stm32f469/src/board.rs` still calls `Rng::fill_bytes` directly (lines 150, 163); no `rng_reset`/`continuous` anywhere in `firmware/` or `crates/` | **not implemented** |
| P0-2 `audit verify --expect-head` + `audit export` | no `expect-head`/`expect_head` in `crates/signer-cli/src/main.rs` or `docs/cli.md` | **not implemented** |
| P0-3 cursor+remaining parsing convention, fuzz pass | no parsing-convention note in `AGENTS.md`/`docs/development.md`; no fuzz pass in `scripts/test.sh` | **not implemented** |
| P0-4 demo's optional `secp256k1` must skip loudly, not report `false` | the exact `try: import secp256k1 … except Exception: results["nostr_signature_valid"] = False` pattern is still in `scripts/trusted/demo_cert_issue.py` (~line 440) | **not implemented** |
| P1-5 milestone-2 decision memo | `docs/key-storage.md` has options A/B/C, no "Decision" section; no commit since the proposal | **not implemented** |
| P1-6 key lifecycle states in `trusted-core` | no `lifecycle`/`pre-activation`/`deactivated` in `trusted-core`/`trusted-card` | **not implemented** |
| P1-7 `FlashSurface` keystore record format | no `FlashSurface` in `crates/` | **not implemented** |
| P2-8..11 ceremony, attestation, secure messaging, anti-rollback | none present (design was to wait for milestone 2 anyway) | **not implemented** |
| P3: idle timeout | `docs/apdu.md:239` still says "there is no idle timeout yet" | **not implemented** |
| P3: `cargo-deny` | no `deny.toml`, no cargo-deny in CI | **not implemented** |

Also filed after the proposal set was written, and therefore not covered by
it: issues **#20** (soak's intermittent PIN loss) and **#24** (board runbook
day image stale) — both open, both in the handover's P0. Conversely, the
proposal set's P0-1..P0-4 and P1 items are carried into the handover's work
list, so the two lists are now one.

**Verdict: the earlier improvement proposals are either merged (the safe,
core parts), rejected with written reasons (the parts that would have broken
the project's own invariants), or consciously deferred to milestone 2. The
2026-12-24 set is entirely unimplemented and is folded into
`HANDOVER.md`'s P0–P3 work list. What remains is exactly that list, plus
issues #20, #24 and #12.**
