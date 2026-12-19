# Emulation and test tiers

The project follows the same tiered idea as `specte-rs` and
`ccid-firmware-rs`: a host pass proves logic, a loopback proves the
application on a host, Renode proves the board image, and the bench proves
the physical device. **A pass at one tier is not a pass at the next.**

## Current tiers

| tier | where | what it proves | status |
|---|---|---|---|
| A | `cargo test` | parsers, policy, state machine, signature encoding | green |
| B | `trusted-sim` integration tests, the user stories, the TCP demo | whole flows with the real tools (`signer-cli`, `pkcs11-tool`, OpenSSL): the APDU contract, local approval, refusal, result binding, independent verification | green |
| C | Renode with the STM32F469 board image | the firmware boots, USB/CCID enumerates, APDUs reach the terminal | **blink image boots in Renode; signer transport not built** |
| D | physical STM32F469I-DISCO | LCD/touch, key storage, reader interoperability | **not built** |

## What exists for tier C/D

- Upstream `ccid-firmware-rs` (at or after the signer's base `f42d94e`) has a
  Renode lane: `tests/hardware/renode/run_f469_usbip.py`,
  `f469-usbip.resc.tmpl`, `stm32f469-ccid.repl.tmpl`, and
  `test_f469_renode_usbip.py`. The local clone in this workspace
  (`deef391`, 2026-11-02) predates that, so fetch the upstream ref before
  reusing it. It builds the firmware for `thumbv7em-none-eabihf`, boots
  Renode with a USB/IP socket, and speaks CCID over it.
- `specte-rs` uses a host loopback (the real device application with a card
  image and a console) before the board; its gate records which tier each
  story reached.
- The signer's APDU contract is implemented once, in `trusted-card`, and
  exercised without TCP or files in `crates/trusted-card/tests/card.rs`. A
  firmware does not reimplement it; it puts its transport in front of it.

## Labgrid availability

The STM32F469 is available through the labgrid coordinator. `stm32-ccid`
(F469 CCID stamp, ST-Link + USB) is free; `f469-specter-film`
(F469I-DISCO, VCP + camera) is currently held by the boltcard bench. See
[labgrid.md](labgrid.md) for the read-only commands and the rules. No
hardware was flashed in this session.

## Suggested Renode lane

1. Add `firmware/stm32f469` with a board transport that routes the profile
   AID to `Terminal` and leaves all other APDUs untouched.
2. Build `--target thumbv7em-none-eabihf`.
3. Reuse the ccid Renode scripts for USB/IP; replace the CCID card with the
   profile surface (or run the profile behind the same reader firmware).
4. Replay the card tests' APDU vectors through the Renode USB/IP socket.
5. Record the result in `docs/verification.md` with the Renode version,
   board revision, and image hash. Do not mark tier D from a Renode pass.

## Why not claim Renode now

There is a blink-only `firmware/stm32f469` binary that links for the
target and boots under Renode: `scripts/renode-smoke.sh` loads the ELF,
runs it for a second, and checks that the PC is in flash past the reset
handler. That proves the image executes in the generic STM32F4 model; it
does not prove USB enumeration, the signer transport, or a working
display/touch path. The roadmap keeps those as explicit milestones.
