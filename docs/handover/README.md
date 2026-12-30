# Handovers

What one agent handed the next, dated and verbatim. A handover describes
the tree at the commit it names; it is not the current state of the work.
The repository's own pages are — the [README](../../README.md),
[AGENTS.md](../../AGENTS.md), [verification](../verification.md), [the
roadmap](../roadmap.md) — and where a handover disagrees with them, they
win.

A handover's work list lives on as issues, so a lane can claim a piece and
be seen claiming it. The queue labels are the fleet's: `agent-ready`,
`agent-claimed`, `agent-pr-ready`, `agent-failed`.

## 2026-12-30: the opencode handover

[The handover prompt](2026-12-30-opencode-handover.md) of 2026-12-24–30,
with its P0–P3 work list, and the
[status of every earlier improvement proposal](2026-12-30-improvement-status.md)
(adopted, rejected with reasons, or deferred to milestone 2). Submitted as
a package with a snapshot of the tree at `792c3ec`, checked against `main`
on 2026-12-30: every "not implemented" claim held. Its work list, as
issues:

| The handover's item | Issue |
|---|---|
| P0, the random generator's swallowed errors | [#32](https://github.com/Amperstrand/signer/issues/32) |
| P0, the audit chain's head becomes a contract, host side | [#33](https://github.com/Amperstrand/signer/issues/33) |
| P0, malformed input fails closed | [#34](https://github.com/Amperstrand/signer/issues/34) |
| P0, a check that cannot run must say so (the demo) | [#35](https://github.com/Amperstrand/signer/issues/35) |
| P0, the board runbook's day image predates the audit chain | [#24](https://github.com/Amperstrand/signer/issues/24) |
| P1, content-aware key policy | [#12](https://github.com/Amperstrand/signer/issues/12) |
| P1, the milestone-2 decision memo | [#36](https://github.com/Amperstrand/signer/issues/36) |
| P2, the audit head's home on the device | [#38](https://github.com/Amperstrand/signer/issues/38) |
| P2, the keystore record format, software lane | [#37](https://github.com/Amperstrand/signer/issues/37) |
| P2, key lifecycle, ceremony, attestation | deferred to milestone 2 by the handover; no issue |
| P3, the idle timeout | [#39](https://github.com/Amperstrand/signer/issues/39) |
| P3, `cargo-deny` in CI | [#40](https://github.com/Amperstrand/signer/issues/40) |
| P3, anti-rollback, a monotonic counter | [#41](https://github.com/Amperstrand/signer/issues/41) |
| P3, secure messaging on the card surface | [#42](https://github.com/Amperstrand/signer/issues/42) |
| A hardware window, with a person at the panel | [#7](https://github.com/Amperstrand/signer/issues/7) |
