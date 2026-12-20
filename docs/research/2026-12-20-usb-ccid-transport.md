# USB CCID transport for the signer: what carries it (2026-12-20)

Scope: the roadmap's open question for the firmware — "Decide what carries
the USB transport" ([roadmap.md](../roadmap.md)) — settled as far as the
facts go, before any code. Sources were read on 2026-12-20: the crates.io
API (versions, licences, dependencies), the published crate tarballs of
`embassy-usb` 0.6.0 and 0.7.0, embassy-usb's repository, and the fleet's own
`ccid-firmware-rs` at its `main` (`8a68088`). Nothing here was built or run
on a board: it is a decision record, not an implementation claim.

## 1. What the signer would be on USB

A smart card reader, with the signer as the card in its slot. The host's
pcscd talks to a CCID reader (USB class 0x0B); the reader forwards APDUs to
the card. The signer's APDU contract lives once, in `trusted-card`, and is
implemented today over the console and the simulator's socket
([architecture.md](../architecture.md), [apdu.md](../apdu.md)); over USB it
would be the same contract behind the same dispatcher, with no second
implementation of the protocol. The approval stays on the device's panel;
nothing in the transport may approve (the threat model's first rule).

What CCID asks of a device (USB CCID 1.10, the class the host stacks speak;
the descriptor embassy-usb builds says `bcdCCID 1.10`): one interface with
two bulk endpoints (OUT for `PC_to_RDR_x`, IN for `RDR_to_PC_x`), an
optional interrupt IN endpoint for `RDR_to_PC_NotifySlotChange`, a 54-byte
functional descriptor, and class-specific control requests (`ABORT`,
`GET_CLOCK_FREQUENCIES`, `SET_DATA_RATE_AND_CLOCK_FREQUENCY`,
`ICC_PRESENCE`, `SlotStatus`), answered by the class. The exchange the
signer needs is the Short APDU level: a `PC_to_RDR_XfrBlock` carries the
APDU; a `RDR_to_PC_DataBlock` carries the response and its status.

## 2. What carries it: three ways

| | what | licence | under the board stack today | what it costs |
|---|---|---|---|---|
| **A. embassy-usb's CCID class** (`embassy_usb::class::ccid`, 0.7.0) | a device class written on embassy-usb's own API: `CcidDevice::new(builder, state, config)` → `CcidReader::read_command` (`CcidCommand`), `CcidWriter::send_data_block`, `send_slot_status`, `send_parameters`, `notify_slot_change`; the functional descriptor, the control requests, the optional interrupt endpoint; 636 lines in `src/class/ccid/device.rs` | MIT OR Apache-2.0 | **no**: the board support package and this firmware lock `embassy-usb 0.6.0`, which has no CCID class (read from the 0.6.0 tarball: `cdc_ncm`, `dfu` only) | the board stack moves: `embassy-usb` 0.6.0 → 0.7.0 with the driver in step (`embassy-usb-synopsys-otg`, 0.3.3 locked today, 0.5.0 the newest), in the BSP first; the BSP's USB CDC examples are hardware-verified on 0.6.0 and would be verified again on the new stack |
| **B. `usbd-ccid`** 0.5.0 (trussed-dev) | the CCID class of the `usb-device` world; `UsbClass` over `usb-device` 0.3; the class SoloKeys and others ship | Apache-2.0 OR MIT | **no**: embassy-usb does not implement `usb-device`'s bus; the two class APIs are different (embassy-usb: `Handler`, `InterfaceHandler`, `EndpointIn/Out` with async read/write; `usb-device`: poll-based `UsbClass`) | an adapter between the two class APIs, or a port of the class — first-party code that embassy-usb 0.7.0 now makes unnecessary |
| **C. behind ccid-firmware-rs** | the fleet's reader firmware carries the signer as its card: its CCID class is proven against pcscd, on the bench and under Renode over USB/IP | GPL-2.0-or-later (as this project) | **no**: it is on `stm32f4xx-hal`, this firmware on embassy, and the two HALs cannot share the chip (the roadmap's own words) | either the signer's application moves to the other HAL, or the reader firmware gains a card frontend that is this firmware — two firmwares on one chip, which the Renode platform cannot even model |

**What is reusable from ccid-firmware-rs under A**: its `ccid-protocol`
crate (CCID message types, constants, ATR parsing) and `ccid-core` (response
builders, PPS validation, a shared handler with 65 tests) are `no_std` and
free of any HAL (their dependencies: `log` with default features off,
`thiserror` with default features off), under GPL-2.0-or-later — the same
licence as this project. Read as the reference for the message semantics
the class leaves to its user, and for the ATR the signer's "card" should
present.

## 3. Decision

**A, after the board stack moves.** The class is in the ecosystem's own
stack, under a licence this project can link, written for the API the
firmware already uses; nothing of it needs to be first-party. The order:

1. The BSP moves to `embassy-usb` 0.7.0 and the matching
   `embassy-usb-synopsys-otg` (its CI matrix builds; its USB CDC examples
   are re-verified on the board, in the BSP's HIL, where the probe-rs/USB
   interference and the `reset_usb_phy()` rule live — its `AGENTS.md`).
   Until then the signer's `Cargo.lock` follows the BSP.
2. The Renode lane first: the BSP's USB platform variant
   (`renode/stm32f469i-disco-usb.repl`, PR #37) under Renode 1.17.1 with
   the DWC2 model, and ccid-firmware-rs's rig shape (`run_f469_usbip.py`:
   the emulated F469's USB on a USB/IP socket, pcscd on the host) — the
   signer's "card" reached through the real host stack with no board, which
   is the proof the roadmap asks for before the panel and USB are called
   done. Not run for this note; the lane is the first unit after the bump.
3. The firmware's third shape: the card behind the CCID class. The panel
   and the approval are untouched; the dispatcher of `trusted-card` is
   fed from `CcidReader::read_command` and answers with `send_data_block`.
   The gate's rule for the image that ships applies as it does to the
   console: an image built with the transport compiled out carries no
   trace of it.

**B is rejected**: a class for an API the firmware does not use, when the
API it uses has one. **C is rejected** as the carrier: two HALs on one chip
is not a shape; what C has proven — the host stack, pcscd, USB/IP under
Renode — is kept as the test rig for A.

## 4. What is not proven here

- That `embassy-usb` 0.7.0's CCID class enumerates with pcscd, OpenSC and
  OpenSSL's provider as a reader with a card in it: not run. The class is
  new in 0.7.0; its behaviour against the real host stack is the Renode
  lane's first result.
- That the bump from 0.6.0 to 0.7.0 leaves the BSP's USB CDC examples
  working on the board: a hardware question, for the BSP's HIL.
- The ATR and the protocol parameters the signer's card should present
  (T=0 or T=1, the data rate): to be read from ccid-firmware-rs's
  `ccid-protocol` and settled against USB CCID 1.10 §4, not from memory.
- The size of the class in flash and RAM on this chip: not measured.

## 5. Sources

- `embassy-usb` 0.7.0: crate tarball read on 2026-12-20 — `src/class/ccid/
  {device,host,types}.rs`, `device.rs` 636 lines; licence MIT OR
  Apache-2.0; `CcidDevice`, `CcidReader`, `CcidWriter`, `Config` with the
  functional descriptor.
- `embassy-usb` 0.6.0: crate tarball read the same day — no `ccid` under
  `src/class/`.
- embassy-usb's repository (`README.md`, `src/class/`): the ready-made
  classes; "Synopsys OTG (dwc2): Available at embassy-usb-synopsys-otg".
- crates.io API: `usbd-ccid` 0.5.0 (Apache-2.0 OR MIT; depends on
  `usb-device ^0.3.2`, `heapless`, `delog`, `interchange`,
  `embedded-time`); `embassy-usb-synopsys-otg` newest 0.5.0 (2026-12-07);
  `kard` 0.0.1 (2017; not considered).
- `Amperstrand/ccid-firmware-rs` at `8a68088`: `crates/ccid-protocol`,
  `crates/ccid-core`, `crates/card-interface` (GPL-2.0-or-later);
  `tests/hardware/renode/run_f469_usbip.py`.
- This project's `Cargo.lock`: `embassy-usb 0.6.0`,
  `embassy-usb-synopsys-otg 0.3.3`; `Amperstrand/embassy-stm32f469i-disco`
  `Cargo.toml`: `embassy-usb = "0.6.0"`.
