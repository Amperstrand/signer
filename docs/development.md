# Development guide

How to build, test and change the signer, and how its documentation is kept
true.

## Prerequisites

- Rust (the `rust-version` in `Cargo.toml`; the project tracks a recent
  toolchain).
- Python 3 with `cryptography`, for the demonstration script.
- `openssl` command line tools.
- Optional, and they unlock more of the stories: `pkcs11-tool` from OpenSC,
  OpenSSL's `pkcs11-provider` (`apt install opensc pkcs11-provider` on
  Debian or Ubuntu), and `nak` (`go install github.com/fiatjaf/nak@latest`)
  to add a third-party check of Nostr signatures. CI installs all three:
  the walkthrough pages record what ran, so the runner needs the same tools
  as the machine the pages were rendered on.

## Build and run

```console
$ cargo build -p trusted-sim -p signer-cli -p trusted-pkcs11
$ target/debug/trusted-sim --help          # the simulator
$ target/debug/signer-cli --help           # the host command line
```

The simulator is the device: it renders review screens, takes approvals on
its console (stdin and stdout, one JSON object per line), and exposes the card
surface on a TCP port on localhost. Its options:

| Option | Meaning |
|---|---|
| `--card-port N` | port of the card surface (default 7432, 127.0.0.1 only) |
| `--fixtures DIR` | where the CA it creates on start is written |
| `--audit FILE` | the device audit log |
| `--nostr-policy FILE` | the device's Nostr policy as JSON |
| `--auto-approve` | approve every request without the console; for unattended tests only |
| `--rng KIND` | the generator the key is made from: `os` (default), or a faulty one that fails the checks on the key, `repeating` or `faulting`, to see the device refuse to make a key; for tests only |

Console commands: `status`, `approve`, `reject`, `cancel`, `page-next`,
`page-prev` (each answers with the page the display is on, `turned` saying
whether it moved), `keys`, `ca-pubkey`, `nostr-pubkey`, `screenshot` (with a
`path`), and `cleanup`, which ends any session as a card reset would. The
pictures are drawn by `trusted-display`, as the device's panel is drawn.

## The gate

```console
$ ./scripts/test.sh
```

It runs, in order:

1. `cargo fmt --check` and clippy with `-D warnings`, for the host and for
   the firmware target.
2. The Rust tests: 193 unit and integration tests.
3. The user stories: 37 scenarios, 378 steps, which run the real tools.
4. A check that the STM32F469 target still compiles for the `no_std` crates,
   that the firmware images link in both shapes with a PIN in them, and
   that an image built without a PIN carries no curve code.
5. The Python demonstration: an independent client of the card protocol.
6. A check that the walkthrough pages in `docs/stories/` match a fresh run.

Everything the gate needs is built locally under `target/`. Run it before
pushing, and quote the run in the pull request: CI runs the same steps,
but on a push to `main` only and never on a pull request — the repository
is public and has runners of its own, and a pull request runs its own copy
of the workflow.

## The supply-chain check

```console
$ cargo deny check
```

`cargo-deny` reads the dependency graph of `Cargo.lock` (every feature,
every target; it builds nothing) against [deny.toml](../deny.toml). CI's
`supply-chain` job runs the same command, with the cargo-deny its pinned
action ships, on every push to `main`; a change to the dependencies runs
it by hand before the push, as it does the gate. A RustSec vulnerability
fails the check, and so does an unmaintained crate anywhere in the graph:
the advisory database is fetched on every run, so an advisory published
today fails the next push. A licence outside the list compatible with
GPL-2.0-or-later fails it, naming the crate, and so does a crate from a
source other than crates.io and the fleet's two repositories; a crate in
two versions, and a yanked version, are warnings. Two advisories are
ignored, each with its reason and the day it expires, in `deny.toml`
itself. It takes cargo-deny 0.21 or newer: an older one refuses an
ignore's `expiry`. A green run says what the advisory database and the
licences each crate declares were on the day it ran. It does not say the
code is free of flaws, nor what a licence's text binds.

## The test tiers

The project proves things in tiers, each closer to the hardware and each
slower:

| Tier | What runs | What it proves | Where |
|---|---|---|---|
| Unit | `cargo test` in each crate | the rules: parsing, policy, approval binding, error codes | `crates/*/src`, `crates/*/tests` |
| Simulator | user stories and integration tests against `trusted-sim` | whole flows, with real tools, against a faithful device model | `crates/signer-stories`, `tests/` |
| Emulation | the firmware images under Renode | the blink image boots, speaks and keeps time; the signer image answers its console and signs once | `scripts/renode-smoke.sh`, `scripts/renode-firmware.sh` |
| Bench | the board on the lab bench | it runs on silicon | not yet reached |

A claim belongs to the lowest tier that supports it, and no higher. See
[verification.md](verification.md) for what is claimed where.

## Parsing untrusted bytes

Every parser that reads a length the host or the card supplied — a count of
bytes, of elements, of characters — walks its input with a cursor and checks
what remains before every slice. Nothing is placed by arithmetic on a length
(`len - 2`, `pos + n` compared with the whole): on the firmware's 32-bit
`usize` a sum with a four-byte length wraps, and a subtraction runs past the
start, so the check is "at least `n` bytes remain", and a length that does
not fit is an explicit error, never a panic. Nothing is set aside to a size a
length names before the bytes arrive: `Vec::with_capacity(n)` of an untrusted
`n` is an abort where the allocation fails, and the firmware's heap is
192 KiB. A parser reads what is there and lets its buffer grow, or takes at
most a bound it can name.

Each parser has a test beside it that feeds it what breaks a reader: every
truncation, a length larger than its buffer, zero, the largest a field can
name, nesting as deep as the input allows, and every byte value. The test
names the error for each, and reads a valid input afterwards.
[verification.md](verification.md#what-the-rust-tests-prove) says which
parsers were found safe and which were fixed.

## User stories

The stories live in `crates/signer-stories/`. Each `.feature` file is a user
story in Gherkin, each scenario gets its own simulator, and the steps run the
real tools: `signer-cli`, `pkcs11-tool`, OpenSSL, the Python demonstration,
and the card protocol itself.

```console
$ cargo build -p trusted-sim -p signer-cli -p trusted-pkcs11
$ cargo test -p signer-stories                      # all of them
$ cargo test -p signer-stories -- --name Nostr      # scenarios or features matching a pattern
$ cargo test -p signer-stories -- --tags @needs-openssl-provider
```

A step without a matching definition fails the run, so a story cannot silently
stop checking something. A scenario whose tool is not installed (tagged
`@needs-pkcs11-tool`, `@needs-openssl-provider`, `@needs-nak` or
`@needs-python-demo`) is left out of a full run, and the runner says which
scenario, and what it needs. Such a run has not run every scenario, so it
does not rewrite the walkthrough pages, which show all of them: it renders
what ran next to the build, and `scripts/story-docs.sh` fails rather than
compare pages it did not render.

### How a story becomes documentation

Every step records what it did: the command line, its output, the bytes
exchanged with the card, what it checked. After the run, each feature is
rendered into a page under `docs/stories/`. Values that differ from run to run
are replaced by placeholders so that the pages are the same for every run:

| Placeholder | Replaces |
|---|---|
| `<tmp>`, `<sim>` | scratch directories |
| `<port>` | the simulator's TCP port |
| `<hex>` | keys, signatures, event IDs, fingerprints |
| `<npub>`, `<note>` | bech32-encoded public keys and event IDs |
| `<now>` | timestamps |
| `<time>` | certificate validity |
| `<ms>` | audit timestamps |
| `<serial>`, `<length>`, `<offsets>` | certificate serial number and DER lengths that vary with a signature |
| `<PEM>` | a PEM block |

CI reruns the stories and fails if the pages differ from what is committed,
so the documentation cannot drift from the behaviour. The rules live in
`crates/signer-stories/src/transcript.rs`; when a new output contains a
value that changes between runs, add a rule there rather than editing a page.

```console
$ scripts/story-docs.sh            # run the stories and refresh docs/stories/
$ scripts/story-docs.sh --check    # fail if the committed pages are out of date
$ scripts/story-docs.sh --images   # also capture the simulator's display into docs/stories/images/
```

The pictures are not compared: they hold values from one run.

### Writing a story

1. **Describe it in `features/`.** Say who wants what and why, then the
   scenario in the words a user would use. Put the exact command in a
   `When I run "..."` step: the walkthrough shows it.
2. **Reuse the existing steps** where you can; they are listed at the top of
   `src/steps.rs`. Conventions:
   - `{string}` arguments are quoted; a value in `/.../` is a regular
     expression, anything else must match exactly.
   - A two-column table has a header row; a one-column table has none.
   - Gherkin tables allow only `\n`, `\|` and `\\` as escapes.
3. **Add a step** only for something a user would say. Put it next to the
   similar ones and record what it checked with `w.check(...)`, so the page
   shows the assertion.
4. **Assert on evidence, not on words.** Prefer the device's audit log
   (`the device audit log shows 1 approved signing operation`) and independent
   tools (OpenSSL, libsecp256k1) over the software's own messages.
5. **Run it, then refresh the pages:** `scripts/story-docs.sh`, and look at the
   page it wrote. If something varies between runs, the `--check` will tell
   you.

### The Python demonstration

`scripts/trusted/demo_cert_issue.py` is deliberately a second implementation
of the card protocol, written from [apdu.md](apdu.md) alone and never sharing
code with the Rust client. It exercises fifteen protocol rules, including
those a host could try to break, and renders screenshots. If the protocol and
its documentation drift apart, this script is what fails.

Each of its checks is verified, verified false, or could not verify
([verification.md](verification.md#what-the-demo-proves)); a check that could
not run, because the library that verifies is not installed, is said on
stderr and does not fail the run. `scripts/trusted/test_demo_cert_issue.py`
holds that rule, against the simulator and with verifiers of its own.

## Where things are

| Crate | Role |
|---|---|
| `trusted-core` | `no_std`. The terminal: sessions, interpreters, the review model, the approval state machine, policy, audit. Device logic that knows nothing about where it runs. |
| `trusted-backend` | The `SignBackend` trait and the software, virtual-card and mock backends. Private key material never crosses this trait's API. |
| `trusted-ca`, `trusted-nostr`, `trusted-firmware` | Applications: each parses one kind of content strictly, builds a review and the authoritative bytes to sign. |
| `trusted-ui` | `no_std`. The view model: which screen the device shows, and which display page of a review. |
| `trusted-display` | `no_std`. The trusted display: lays a screen out for the 480×800 panel (wrapped, paged, nothing dropped), draws it with `embedded-graphics` on any RGB888 target, and maps touch to actions. `cargo run -p trusted-display --example preview` writes PNGs of a few screens. |
| `trusted-card` | `no_std`. The card side of the profile: its state, the APDU dispatcher (`docs/apdu.md`), and the local actions (approve, reject, cancel, page). The simulator and the firmware both use it. |
| `trusted-sim` | The simulator: the console, the TCP card surface, screenshots and the disposable CA. |
| `trusted-client` | The host side of the card surface and console, used by the CLI, the stories and the PKCS#11 module. |
| `signer-cli` | The command line. |
| `trusted-pkcs11` | A read-only PKCS#11 module built on `native-pkcs11`. |
| `signer-stories` | The user stories and the walkthrough renderer. |
| `trusted-satochip` | Optional APDU layer for a Satochip card as a Nostr key. |
| `signer-firmware` (`firmware/stm32f469`) | The board: its console protocol (tested on the host), and for the firmware target the UART, the panel, the touch controller and the hardware RNG of the STM32F469I-DISCO. |

The contracts between them are described in
[architecture.md](architecture.md); the wire protocol in [apdu.md](apdu.md).

## Adding an application

The rules are in `AGENTS.md`; in short: an `AppId` and an `Application`
implementation that parses strictly and builds the bytes to be signed in
`review()`, tests for the good, the malformed and the refused cases, a story,
and updates to [apdu.md](apdu.md), [architecture.md](architecture.md) and
[verification.md](verification.md).

## Working on the documentation

| When you change | Update |
|---|---|
| behaviour a user sees | the story that shows it, then `scripts/story-docs.sh` |
| a command or its output | [cli.md](cli.md) and the story that runs it |
| the card protocol | [apdu.md](apdu.md), the Python demonstration, and a card-protocol story |
| what is proven | [verification.md](verification.md), and the front page's table |
| the design | [architecture.md](architecture.md) and [threat-model.md](threat-model.md) |
| dependencies | the licence check in `AGENTS.md`, and the research notes |
| plans | [roadmap.md](roadmap.md) |

Documentation states what is, not what is planned to be; plans go in the
roadmap. Numbers (tests, scenarios) are quoted from a real run.
