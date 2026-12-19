# STM32F469 firmware status

There is **no flashable firmware binary in this repository yet**. The
application logic is `no_std` and is checked for
`thumbv7em-none-eabihf`, but the board bring-up (clock, display, touch,
key storage, transport) is the next milestone.

The intended board is the STM32F469I-DISCO (the same platform family as
`specte-rs`). The original prototype's integration notes are in
[`../docs/board-bringup.md`](../docs/board-bringup.md); they describe the
feature-gated APDU seam in `ccid-firmware-rs` and the BSP display/touch
path.

Bring-up order:

1. Establish a known-good `thumbv7em-none-eabihf` build of the BSP/HAL
   combination used by `specte-rs` or `ccid-firmware-rs`.
2. Add a `firmware/stm32f469` crate that wires `Terminal` to a board
   transport (USB CCID/Escape or serial) and to the LCD/touch review UI.
3. Replace `SoftwareBackend` with a hardware-backed `SignBackend`
   (RDP/PCROP-protected flash key, or a JavaCard applet).
4. Validate under Renode, then on the bench with the same APDU demo.

Do not claim hardware-backed non-extractability until step 3 is done and
independently reviewed.
