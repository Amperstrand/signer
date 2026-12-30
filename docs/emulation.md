# Emulation and test tiers

The project follows the same tiered idea as `specte-rs` and
`ccid-firmware-rs`: a host pass proves logic, a loopback proves the
application on a host, Renode proves the board image, and the bench proves
the physical device. **A pass at one tier is not a pass at the next.**

## Current tiers

| tier | where | what it proves | status |
|---|---|---|---|
| A | `cargo test` | parsers, policy, state machine, signature encoding, the card without a simulator, the display's layout, the firmware's console | green |
| B | `trusted-sim` integration tests, the user stories, the TCP demo | whole flows with the real tools (`signer-cli`, `pkcs11-tool`, OpenSSL): the APDU contract, local approval, refusal, result binding, independent verification | green |
| C | Renode with the STM32F469 board image | the firmware image boots, answers its console, makes a key, signs | **the signer image runs and passes 51 checks over its console, and the image without a PIN says so; the panel, the touch controller and USB are not modelled** |
| D | physical STM32F469I-DISCO | LCD/touch, key storage, reader interoperability | **boots on a board (2026-12-20): the boot line, the touch controller answering, 27 tap-free checks, the serial round-trip; taps and the panel not yet seen** ([verification.md](verification.md#what-the-board-proves)) |

## Tier C: what runs under Renode

- The platform is `tests/hardware/renode/stm32f469i-disco.repl`: Renode's
  generic STM32F4, which has the flash, 256 KiB of SRAM, the UARTs, the GPIO
  ports, the clock controller, the random generator, the timers and the I2C
  ports, plus the upper 64 KiB of the chip's SRAM. The file is a copy of
  the board support package's `renode/stm32f469i-disco.repl`
  (Amperstrand/embassy-stm32f469i-disco, commit `806f56c2`), which owns
  it; the Renode job in CI diffs the copy against the owner's file and
  fails when they differ, so a change there is a decision taken here.
- `scripts/renode-smoke.sh` boots the blink image and requires three things:
  that it says it is up on the console, that it says so again later (time
  passes for it), and that the program counter is in the flash. The last on
  its own proves nothing: a wait loop that never ends has one too.
- `scripts/renode-firmware.sh` builds the signer image without the panel
  and with `test-touch`, first without a PIN and then with one, and
  checks two things. `tests/hardware/renode/no_card.py` (5 checks): the
  image without a PIN says at boot that it has none, says why it has no
  card, and answers every line with that reason. And
  `tests/hardware/renode/console.py` plays a session over the console
  socket (52 checks): boot, the boot line said again on request, the
  published key, the PIN, a digest request, a finger that went down before
  the review appeared or that the host's replacement of the request left
  under it, no signature without approval, touches that are not a tap, a
  tap that is, a signature that verifies under the published key, a
  certificate issued for a request, a signed manifest, one `sign` record in
  the audit per signature, deauthentication, and the audit records said
  over the console forming one chain, checked with a second implementation
  of it; and the first of them, the key's record: the generator `stm32f4-rng`,
  no reset, the continuous test passed, which says what the firmware's
  checks made of the model's words and nothing of a real generator. Then the same session
  once more with nobody at the board (`--touch none`): the checks that
  need a finger are skipped by name, nothing fails, and it ends cleanly —
  the mode an unattended window runs in, proved here before a board
  needs it. And
  `tests/hardware/renode/soak.py` signs through more rounds on the same
  device (ten in the lane), each verified on the host, each ending in a
  logout and a login.
- All three lanes are in CI, in the `renode` job of the workflow: it
  fetches Renode's self-contained build of version 1.16.1 from the
  project's release, checks it against the digest GitHub publishes for the
  asset, and runs the blink image, the session and the serial path.

What they do not model: the DSI display, the SDRAM controller behind it,
the touch controller, and anything USB. So they say nothing about the panel
or about CCID.

Two things were learned about Renode on the way, and are worth knowing
before reading too much into a run:

- Its timers run at the frequency the platform file gives (10 MHz for the
  generic F4), where the firmware's default clock makes it expect 16 MHz.
  The firmware's clock runs slow as a result: what it counts as two seconds
  took 3.2 seconds of emulated time.
- A line that arrives while the device is transmitting is not reliably
  received, even when its characters are 60 ms apart, while the same
  characters arrive whole when the device is idle (see
  [the firmware's README](../firmware/README.md)). That is the emulator's
  model, confirmed on a board on 2026-12-20: forty boot-line requests sent
  in pairs, the second while the device answered the first, and forty
  answers came back. The lane still sends one line and waits for the
  answer, because it also runs here.

## What exists for tier D

- Upstream `ccid-firmware-rs` (at or after the signer's base `f42d94e`) has a
  Renode lane: `tests/hardware/renode/run_f469_usbip.py`,
  `f469-usbip.resc.tmpl`, `stm32f469-ccid.repl.tmpl`, and
  `test_f469_renode_usbip.py`. The local clone in this workspace
  (`deef391`, 2026-11-02) predates that, so fetch the upstream ref before
  reusing it. It builds the firmware for `thumbv7em-none-eabihf`, boots
  Renode with a USB/IP socket, and speaks CCID over it. That firmware is on
  `stm32f4xx-hal`; this one is on embassy, and the two cannot share the
  chip. Which of them carries the USB transport is a decision still to make
  ([roadmap.md](roadmap.md)).
- `specte-rs` runs on this board with the same embassy board support package
  this firmware uses, and was followed for the order of bring-up.
- The signer's APDU contract is implemented once, in `trusted-card`, and
  exercised without TCP or files in `crates/trusted-card/tests/card.rs`. The
  firmware does not reimplement it; it puts its console in front of it.

## Labgrid availability

The STM32F469 is available through the labgrid coordinator. `stm32-ccid`
(F469 CCID stamp, ST-Link + USB) was free at the last query;
`f469-specter-film` (F469I-DISCO, VCP + camera) is held by the boltcard
bench by the owner's decision. See [labgrid.md](labgrid.md) for the
read-only commands and the rules. No hardware was flashed: there has been no
owner-authorized hardware window.

## For the bench

1. Build the image with the panel and with a PIN made for the session, and
   flash it over ST-Link. Read the boot line on the console: it says whether
   the SDRAM passed its test and whether the touch controller answered.
2. Run the same session over the ST-LINK serial port, with the taps made
   with a finger:

   ```console
   SIGNER_PIN=<the PIN> python3 tests/hardware/renode/console.py --no-renode \
     --port /dev/serial/by-id/<the ST-Link's port> \
     target/thumbv7em-none-eabihf/release/signer-firmware
   ```

   It asks for each tap and waits; the checks that need touches nobody can
   be asked to make are reported as skipped. Check whether a line sent
   while the device is answering is received (the firmware's README has the
   question).
3. Record the result in [verification.md](verification.md) with the board
   revision and the image's hash. Do not mark tier D from a Renode pass.

The serial path has been exercised only as far as it can be without a board:
`tests/hardware/renode/selftest_serial.py` runs the session over a
pseudo-terminal bridged to Renode, with the taps asked for as a person would
be asked and then made through the console.
