# STM32F469 firmware

`firmware/stm32f469` holds the trusted signer for the STM32F469I-DISCO:
the card (`trusted-card`) behind a serial console, its display on the
board's panel, and approval on the touch controller.

> **It ran on a board on 2026-12-20 and 2026-12-21**: the image booted, its
> boot line said the touch controller answered, the checks of the session
> that need no finger passed there (34 on the second day), and the panel
> showed every page the session put up, photographed by the bench camera;
> no finger has tapped. Before that it had run only under Renode, on an
> emulated Cortex-M4 with
> the chip's clock controller, random generator, timer and one UART, and
> none of the board's own parts. What the board proves, and what it does
> not, is in [the verification page](../docs/verification.md#what-the-board-proves);
> what the emulator proves is listed below.

## Two shapes

| build | has | for |
|---|---|---|
| default (`panel`) | the console, the panel, the touch controller | the board |
| `--no-default-features` | the console | a machine without the panel: Renode |

Two features are for tests and must never be in an image for a board:
`test-touch`, which lets the console carry touch samples (a host could
tap), and `trusted-card/test-auto-approve`. The gate fails if either reaches
the board image.

## What the device is

- **Its key** is a P-256 software key made from the hardware random
  generator at every boot. It exists for that boot only, is not
  hardware-backed, and the display says so: `Device CA (software key, new at
  every boot)`. The generator is read through the checks the chip's manual
  leaves to software ([`trusted_core::rng`](../crates/trusted-core/src/rng.rs),
  [`device.rs`](src/device.rs)): each word must differ from the one before
  it, each fault is recovered from by a reset and counted, and past three
  resets no key is made. The device's first audit record says which
  generator the key came from, how many resets it took, and that the test
  passed; the serial numbers it issues come from the same generator, through
  the same checks. This is not a proof that the generator is healthy.
- **Its PIN** is fixed when the image is built, from the `SIGNER_PIN`
  environment variable (4 to 8 bytes, none `00` or `FF`). There is no
  default: an image built without one boots, says
  `{"event":"fatal","why":"built without SIGNER_PIN, so the device has no
  PIN"}`, and offers no card. A device that keeps its key needs a way to
  set a PIN on the device itself; that does not exist yet.
- **No Nostr key.** The Nostr software backend is host-only, and there is no
  hardware secp256k1 backend yet. A Nostr request is refused as unsupported
  (`6A86`), not for a reason a user has to read.
- **No wall clock.** Its clock counts from boot and stamps every audit
  record `firmware-uptime-no-rtc`. A certificate issued by this device
  would be valid from the epoch of its own clock: the review shows the
  dates, and that is a reason to refuse such a request until the RTC is
  implemented.
- **Memory.** The heap is 192 KiB of the on-chip SRAM: the terminal reserves
  a request's buffer when the request begins, and the policies admit no
  request larger than the card's bound of 64 KiB. Key material stays in the
  chip; the SDRAM behind the panel is only the frame buffer. The stack is
  32 KiB. A release build with a PIN is 142 KiB of flash with the panel and
  122 KiB with the console only, and 196 KiB of RAM besides the stack, of
  the chip's 2 MiB and 320 KiB. (The 320 KiB is one run of addresses on
  this chip: RM0386, the reference manual of the STM32F469, section 2.3.1
  has SRAM1 and SRAM2 at `0x2000 0000` and SRAM3, 128 KiB, at
  `0x2003 0000`, so the stack at `0x2005 0000` is in SRAM. The 64 KiB of
  CCM at `0x1000 0000` are not used.) (An earlier revision of this page quoted
  79 and 58 KiB: those were images built without a PIN, in which the card
  is not there to take the space.)
- **No PIN, no card.** The PIN is fixed when the image is built. Built
  without one, the device has no card to offer, and the card is not in the
  image: there is no curve code in it at all, so nothing could sign,
  however the device were asked. The gate builds that image and checks its
  symbol table.

## The console

The console is on the ST-LINK virtual COM port: USART3, PB10 sends and PB11
receives, 115200 8N1. That is the port ST wires to the kit's ST-LINK/V2-1
(UM1932, the user manual of the STM32F469I-DISCO, section 4.11: USART3,
115200 bit/s, 8 data bits, no parity, one stop bit, no flow control; the
pins are as Zephyr's board page for the kit lists them, PB10 and PB11).
It stands in for the card transport that is still to come (USB CCID) and
carries the card protocol of [apdu.md](../docs/apdu.md).

| the host sends | the device answers |
|---|---|
| `A <hex>` | `R <sw>`, or `R <sw> <hex>` when there is data |
| `S` | `{"event":"status",...}` |
| `B` | the line said at boot, again |
| anything else | `E unknown line` |

The device also says what it does, one line each:

- at boot, `{"event":"boot","board":...,"version":...,"profile":...,"heap":true,"panel":...,"pin":true}`
  (with the panel: also `"touch"`, whether the touch controller answered),
  or `{"event":"fatal","why":...}` when it cannot offer its card (no PIN;
  the SDRAM behind the display failed its test; the random generator
  refused, and why), after which it stays up, blinking, and answers every
  line it is sent with that same line;
- every audit record of the card, in the card's own JSON. The first is the
  key's, `{"seq":1,"op":"keygen",...,"key_id":1,...,"rng_source":"stm32f4-rng","rng_resets":0,"rng_test":"passed",...}`,
  and it is said after the first line the host sends, whatever that line
  is;
- `{"event":"screen",...}` whenever what the display should show changes.

A console opened after the device has booted, as on a board after a flash,
has missed the boot line: it asks for it with `B`. A device without a card
has no `B`: it answers every line with its reason, so the same question
learns it. The device's side of the console is `signer_firmware::protocol`.
It has no hardware in it and is tested on the host; the console approves
nothing.

**One line at a time.** A host sends a line and waits for the device to
finish answering before it sends the next. Under Renode, what arrives while
the device is transmitting is not received reliably. A board does not do
the same: on 2026-12-20, forty boot-line requests sent in pairs (the second
landing while the device answered the first) brought forty answers back.
The measurements that isolate the emulator:

- a 76-byte line sent the instant the previous reply began lost its first
  37 bytes, four times out four;
- a command sent one character at a time *during* a reply was lost or
  corrupted even with the characters 60 ms apart (seven character times,
  far too slow for an overrun on a real line), and arrived whole when the
  device was idle;
- a burst that arrived while the device was busy without transmitting
  arrived whole.

That last pair points at the emulator: a real USART raises its receive flag
for every byte, and its controller re-enters the handler while the flag
stands. The board confirmed it (above). The rule stays for hosts: one line
in, the answer out, then the next; it is listed in
[verification.md](../docs/verification.md).

## Building

```console
cargo build --locked -p signer-firmware --target thumbv7em-none-eabihf             # the board
cargo build --locked -p signer-firmware --target thumbv7em-none-eabihf --no-default-features
./scripts/renode-firmware.sh                    # builds the Renode image with a PIN made for the run
cargo run -p trusted-display --example preview -- /tmp/screens   # PNGs of a few screens
```

The board support package is `embassy-stm32f469i-disco`, at the revision
specte-rs runs on this board, and the firmware follows that project's
order of bring-up: the console first, then the SDRAM, the display and the
touch controller. Its `memory.x` is the same as ours, because the linker
finds the package's first.

## The Renode lanes (a host with `renode` on `PATH`; CI runs them too)

```console
./scripts/renode-smoke.sh      # the blink image boots, speaks, and keeps time
./scripts/renode-firmware.sh   # the image without a PIN says so (5 checks); with one, 52, then ten rounds more
./scripts/renode-serial.sh     # the board's way, without a board: 44 checks
SIGNER_PIN=<pin> python3 tests/hardware/renode/soak.py <image> 150   # a quarter of an hour of signing
```

The firmware lane builds two images: the one without a PIN, which
`tests/hardware/renode/no_card.py` checks says it has no card and keeps
saying so; then the one with a PIN made for the run, which
`tests/hardware/renode/console.py` takes through the session and
`tests/hardware/renode/soak.py` takes through ten more rounds of signing.
The image left on disk is the second, and it has the PIN of that run. The
serial lane builds the image once more, with a PIN of its own, and
`tests/hardware/renode/selftest_serial.py` takes it through the serial-port
code over a pseudo-terminal bridged to Renode. CI runs all three under the
Renode it fetches for itself.

The platform file is `tests/hardware/renode/stm32f469i-disco.repl`: Renode's
generic STM32F4 plus the upper 64 KiB of SRAM. It is a pinned copy of the
board support package's `renode/stm32f469i-disco.repl`, which owns it; the
CI's Renode job diffs the copy against the owner's file. Not modelled, so
not run: the DSI display, the SDRAM controller, the touch controller,
anything USB.

## What is proven, and what is not

| proven (by the gate, on the host) | not proven |
|---|---|
| the console protocol around the card, including the session timeout, the idle bound and the touch seam; and, over five hundred sessions with the heap counted, nothing of a session, a tick or a tap is kept | that the image boots on the board; and that the device's own timer counts two minutes of idle there, which under Renode is the emulator's model |
| the display's layout, paging and touch zones (`trusted-display`), and that a tap is made on the page the finger went down on | that the panel shows anything, or that the touch controller answers — each seen once on a board, on 2026-12-21, by a camera and by the console ([verification.md](../docs/verification.md#what-the-board-proves)); by neither the gate nor the emulator |
| both images compile, link and pass clippy for the target, built with a PIN so that the card is in them; and an image built without a PIN carries no curve code | the real random generator, the real UART, the SDRAM |
| the device's key made from a scripted generator through the code the board uses: the first record says how, the refusals (a repeated word; more resets than allowed) make no card, and a generator that refuses after the key refuses the next certificate while a digest still signs | that the register reads under it work on the chip; that the checks find anything wrong with a real generator; that the generator's output is unpredictable. The checks are the two the manual leaves to software, not a statistical test |
| under Renode: the image boots, makes a key, answers the card protocol, refuses without approval, approves on a tap, signs a digest, a certificate and a manifest, each once and each verifying under the published key; its first audit record says the key came from `stm32f4-rng` with no reset and the test passed (against Renode's model of the generator, which sets no flag); and the image built without a PIN says why it has no card, and says it again to a console that asks | USB CCID, a wall clock, a PIN set on the device, a hardware-backed key |

## Bring-up on the board

1. Build the image with the panel and with a PIN, and flash it over
   ST-Link. For development the PIN is `1234` (the owner's rule of
   2026-12-20, every project); the gate's own images keep a PIN made for
   the run, and a deployment image has none compiled in — that shape is a
   roadmap item ([roadmap.md](../docs/roadmap.md), "The PIN: development
   and deployment"). Read the console: a boot line says whether the
   touch controller answered; a fatal line says why the device has no card
   to offer (no PIN, the SDRAM behind the display failed its test, or the
   random generator refused). The session can also learn this later, from
   a port opened after the boot.
2. Run the same session the Renode lane runs, over the ST-LINK serial port,
   with the taps made with a finger:

   ```console
   SIGNER_PIN=<the PIN> python3 tests/hardware/renode/console.py --no-renode \
     --port /dev/serial/by-id/<the ST-Link's port> \
     target/thumbv7em-none-eabihf/release/signer-firmware
   ```

   It asks for each tap and waits. The checks that need touches nobody can
   be asked to make are reported as skipped. With nobody at the board, say
   so: `--touch none` skips every check that needs a finger by name, ends
   each request with a host's rejection, and ends cleanly after the ones
   that need none (35 pass under Renode, 20 skipped by name;
   [verification.md](../docs/verification.md#what-the-board-proves)).
   The Renode lane runs that mode once too, so it is proved before a
   board needs it.

   Give `SIGNER_PIN` the PIN the image was built with. A PIN the device
   refuses ends the session at once with the status word: `63C2`, then
   `63C1`, and the third wrong PIN locks the device (`6983`) until it is
   reset, which also makes a new key.
3. Record the result in [verification.md](../docs/verification.md) with the
   board revision and the image's hash. A Renode pass is not a board pass.

The serial path has been exercised here only as far as it can be without a
board: `selftest_serial.py` in the same directory runs the session over a
pseudo-terminal bridged to Renode, with the image booted before the port
was opened (its boot line missed, as after a flash), and the taps asked for
as a person would be asked and then made through the console. It proves
the serial transport, the missed boot line and the prompts work, nothing
about a board.
