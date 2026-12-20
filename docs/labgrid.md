# Labgrid and on-device testing

Status: **run on a board on 2026-12-20**, under a window the owner granted,
on the F469 whose place is `f469-specter-film`, taken through the
coordinator (the board's previous image was not backed up and the signer
image was left on it, both by the owner's rule for labgrid development
boards). What ran and what it proved:
[verification.md](verification.md#what-the-board-proves). What is left for
a person at the panel is issue #7. The seats table below was read by the
session that queried the coordinator before the run; the paragraphs after
it say what the run found.

## What the coordinator currently exposes

`labgrid-client who` and `labgrid-client -p <place> show` (read-only) show:

| place | device | resources | status |
|---|---|---|---|
| `stm32-ccid` | STM32F469 CCID stamp, Cherry ST-2xxx profile | `stm32f469-ccid/USBDevice`, `stm32f469-stlink/SerialPort` | **free** |
| `f469-specter-film` | STM32F469I-DISCO specter film rig | `f469-specter-vcp` serial, `s20-camera` | **held by `ubuntu@ai-legion-small` since 2026-12-16**, owner-assigned to the boltcard bench (phone screen/camera) |
| `stm32-f746` | STM32F746-DISCO | serial + USB | free |
| `vcard-satochip` | virtual Satochip in jCardSim behind the vjavacard bridge (`ccid-firmware-rs/tests/hardware/host/vjavacard`) | network service | free at last query; may be leased by CI, check first |
| `vcard-javacard` | virtual JavaCard behind the same vjavacard bridge | network service | available |

What the run of 2026-12-20 found about the two F469 seats:

- **`f469-specter-film` is the board's place**, and the only F469
  flashable from ai-legion-small: its ST-Link (`066FFF505567494867224125`)
  is on that host's USB, its console port is the place's resource, and the
  board has the display and the touch controller (the boot line said
  `touch: true`). One board, one place: every project takes this same
  place for that board (Amperstrand/hackathon-tooling
  `docs/handbook/one-board-one-place.md`).
- **`stm32-ccid` is free, and is on another host.** Its serial console
  reaches this host over labgrid, but its ST-Link's debug port sits on
  ai-legion-nfc with no usbip export and no ssh resource in the place, so
  it cannot be flashed from here; and it is the CCID stamp, probably
  without the display. A window there is run from that host, or by
  whoever holds the board.
- The hold on the boltcard bench (since 2026-12-16) was lifted by the
  owner for the day's window and not re-taken; whether it returns is the
  owner's word.

## Rules

- Acquire through labgrid before touching USB, serial, or power. Do not run
  `probe-rs`, `openocd`, `pcscd`, or a serial console outside a place lease.
- **Take the board's place, and sign the hold.** The place is the board's
  (`f469-specter-film` for the F469 on ai-legion-small); the hold is signed
  with `LG_USERNAME='signer#<issue>~est=<duration>~<purpose>'` on the
  acquire — the bench's convention (conwrt-bench
  `docs/labgrid-coordination.md`), so that `labgrid-client who` names who,
  why and for how long — and released under the same signed name (an
  unsigned release of a signed hold is refused as another user's). A
  comment on the place says what the board carries now; it outlives the
  release. The day's window was signed by its comment only; `who` showed
  bare `ubuntu@ai-legion-small` for it.
- Do not power-cycle the F469 casually; the bench notes record USB CDC
  wedges from concurrent access. Use the labgrid USB gate and one owner per
  place.
- Flashing is an owner-authorized operation. Record the image hash and the
  place in the evidence, and release the place in a `finally`.
- `stm32-ccid` has an ST-Link serial and a USB CCID interface; the signer
  firmware would use the ST-Link for flashing/console and the USB interface
  for CCID. The trusted display path needs `f469-specter-film` or a board
  with the LCD.
- The signer firmware's console is on the ST-Link serial port (USART3,
  115200 8N1). With a window on a seat that has the display, the session to
  run is the one the Renode lane runs, over that port:

  ```console
  SIGNER_PIN=<the PIN> python3 tests/hardware/renode/console.py --no-renode \
    --port /dev/serial/by-id/<the ST-Link's port> <the image>
  ```

  It asks for each tap and waits for a finger. The port may be opened after
  the device has booted: the session asks for the line said at boot.
  `SIGNER_PIN` must be the PIN the image was built with; a refused PIN ends
  the session at once, and the third wrong one locks the device until a
  reset. Its bring-up order is in `firmware/README.md`.

## Dry-run lanes with specte-rs / Renode

The tier model is in [emulation.md](emulation.md). For this signer:

1. **Host unit/integration** (done): parsers, policy, state machine,
   signature encoding, simulator APDU flow.
2. **Loopback** (done): `trusted-sim` speaks the profile APDU surface and the
   demo verifies certificates and Schnorr signatures.
3. **Renode**: `scripts/renode-smoke.sh` already boots the blink image and
   checks the PC leaves the reset handler. For the signer, reuse the
   `ccid-firmware-rs` lane (`tests/hardware/renode/run_f469_usbip.py`,
   `f469-usbip.resc.tmpl`, `stm32f469-ccid.repl.tmpl`): build the firmware,
   boot Renode with USB/IP, and replay the card tests' APDU vectors.
   This proves boot/USB/CCID without hardware.
4. **Bench**: first done 2026-12-20 on `f469-specter-film` without a
   finger ([verification.md](verification.md#what-the-board-proves)); what
   remains there is #7 (a person's taps, eyes on the panel). `stm32-ccid`
   would carry the CCID transport when the firmware has USB, from the
   host it sits on.

## Commands

```bash
# read-only status
labgrid-client who
labgrid-client -p stm32-ccid show
labgrid-client -p f469-specter-film show
labgrid-client -p vcard-satochip show

# only with owner authorization, the hold signed, released under the same name:
ID='signer#<issue>~est=30m~<purpose>'
LG_USERNAME="$ID" labgrid-client -p f469-specter-film acquire
labgrid-client -p f469-specter-film set-comment "$ID"
# ... flash / console / test ...
labgrid-client -p f469-specter-film set-comment "window closed: what the board carries"
LG_USERNAME="$ID" labgrid-client -p f469-specter-film release
```

A helper `scripts/labgrid-status.sh` runs only the read-only commands.
