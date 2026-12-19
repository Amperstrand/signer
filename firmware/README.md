# STM32F469 firmware status

`firmware/stm32f469` contains a **bring-up smoke-test binary**: it configures
the clock and blinks LD1 (PG6) on the STM32F469I-DISCO. It links for
`thumbv7em-none-eabihf` (about 13 KiB of text in debug) and boots under
Renode (`scripts/renode-smoke.sh`), but it has not been run on hardware. It
does **not** yet wire the trusted terminal, USB/CCID, the LCD, or key
storage. `memory.x` uses 256 KiB of the 320 KiB SRAM so the image also runs
on the generic STM32F4 Renode platform; the CCRAM is left to the
application.

Build it from the repository root:

```bash
cargo build -p signer-firmware --target thumbv7em-none-eabihf
```

The board-specific notes below describe the full integration.

The intended board is the STM32F469I-DISCO (the same platform family as
`specte-rs`). The blink binary uses the same `stm32f4xx-hal` fork pin as
`ccid-firmware-rs`. The original prototype's integration notes are in
[`../docs/board-bringup.md`](../docs/board-bringup.md); they describe the
feature-gated APDU seam in `ccid-firmware-rs` and the BSP display/touch
path.

Bring-up order:

1. Run the blink binary on the bench to confirm the toolchain, clock, and
   board revision.
2. Replace the blink loop with a board transport that routes profile APDUs
   to `Terminal` (USB CCID/Escape or serial) and to the LCD/touch review UI.
3. Replace `SoftwareBackend` with a hardware-backed `SignBackend`
   (RDP/PCROP-protected flash key, or a JavaCard applet).
4. Validate under Renode, then on the bench with the same APDU demo.

Do not claim hardware-backed non-extractability until step 3 is done and
independently reviewed.
