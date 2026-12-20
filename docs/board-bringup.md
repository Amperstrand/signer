# STM32F469 board bring-up

> This document is the integration plan written for the original
> `ccid-firmware-rs` profile. It is still the best seam map, but this
> repository is standalone: the `trusted-*` crates are no longer inside the
> CCID workspace. Either graft them back as a feature-gated profile or add a
> new `firmware/stm32f469` crate that depends on them and implements the
> transport.
>
> Since this was written, `firmware/stm32f469` became a signer firmware on
> embassy: the card behind a serial console, its display on the panel,
> approval on the touch controller. It runs under Renode and has not been on
> a board. The seam map below is still the one to follow if the signer moves
> behind `ccid-firmware-rs` for USB CCID; that decision is open
> ([roadmap.md](roadmap.md)).

Everything below is written for the next agent/engineer picking this up on
the bench. All host-side logic is done and tested; nothing here requires
re-architecting.

## 1. What already exists (host-verified)

- `crates/trusted-core`, `trusted-backend`, `trusted-ca`, `trusted-ui`: no_std(+alloc) application
  logic; **cross-compiles for `thumbv7em-none-eabihf`** (rlib sizes recorded
  in [verification.md](verification.md)). Same code runs the simulator.
- `crates/trusted-sim`: headless terminal (JSON console + TCP card surface +
  PNG screenshots). The console IS the stand-in for the touchscreen; replace
  it with touch on HW.
- `scripts/trusted/demo_cert_issue.py`: end-to-end demo + OpenSSL evidence.
- Profile APDU contract: [apdu.md](apdu.md) (+ `TT_COMMIT` correction: the
  host commits, but approval comes only from the local UI; there is no
  host-callable APPROVE).

## 2. Firmware integration seam (upstream ccid-firmware-rs points)

1. **APDU routing**: `firmware/ccid-firmware/src/ccid_core.rs`
   (`CcidMessageHandler::handle_message`, before `delegate_to_core()`) or a
   `ReaderProfile`-style const in `crates/ccid-core/src/handler.rs`
   (`apdu_pipeline`/`handle_xfr_block_contact`). Precedents:
   `ReaderProfile::PSEUDO_APDUS` (CLA 0xFF GET UID), `PC_to_RDR_Secure` PIN
   interception, PPS echo. Gate behind a new cargo feature `trusted-hsm` so
   default builds are byte-identical to upstream.
2. **Display/input**: reuse the `display` feature path — `pinpad/ui.rs`
   (`Keypad`, `TouchHandler`, `AppMode` FSM) is the pattern; plug the
   `trusted-ui::Screen` view model into an equivalent draw function for the
   BSP LCD (`vendor/stm32f469i-disc` `lcd.rs`/`touch.rs`, 0BSD).
3. **Clock**: implement `TrustedClock` with the RTC (or DWT ms tick);
   provenance string e.g. `"stm32-rtc"` flows into audit records.
4. **Serials/RNG**: implement `SerialSource` with the STM32 hardware RNG
   (the CCID repository's `docs/SECURITY_AND_BOOTLOADER.md` lists the RNG unit).
5. **Key storage**: start with `SoftwareBackend` (flash sector) as a bring-up
   stepping stone, then move the CA key to a JavaCard via a `SignBackend`
   impl over the ISO 7816 transport (`smartcard.rs`/`t1_engine.rs`) —
   IsoApplet is the recommended P-256 applet (PRIOR-ART.md §3).
6. **Audit**: `trusted_core::audit::RingAudit` in RAM now; hash-chained
   records in the reserved flash sector per [threat-model.md](threat-model.md) §6 later.

## 3. Suggested bring-up order

1. `cargo build -p ccid-firmware-rs --target thumbv7em-none-eabihf
   --features stm32f469,profile-cherry-smartterminal-st2xxx` on untouched
   upstream to establish the baseline firmware binary.
2. Add the feature-gated seam (§2.1) answering only SELECT-AID
   (`F0 54 54 50 01`) with the FCI; everything else still passes through.
3. Wire `Terminal` + `SoftwareBackend` behind the feature; flash; verify the
   profile APDU flow with `scripts/trusted/demo_cert_issue.py` against
   pcscd + the reader (or Renode first: `tests/hardware/renode/
   run_f469_usbip.py`).
4. Add the review screen on the LCD; move approval from console to touch.
5. Switch the backend to the JavaCard applet; re-run the demo unchanged
   (the demo only speaks APDUs — backend choice is transparent to it).

## 4. Known constraints / cautions

- The BSP is a vendored fork (`[patch."…stm32f469i-disc"]` → `vendor/`);
  do not "update" it casually (issue #193 story in upstream AGENTS.md).
- USB identity profiles (Cherry/Gemalto) matter for pcscd recognition;
  add a `device_profile` entry if the trusted terminal wants its own VID/PID.
- Keep `test-approve` (core feature) OFF in firmware builds; the sim uses
  explicit user events, not injected approvals.
- libccid bError contract (the CCID repository's `docs/PCSC_HOST_CONTRACT_AUDIT.md`): profile status
  words were chosen to stay inside the documented shapes.
- Physical Satochip card: DO NOT reset/reprovision (task constraint). The
  prototype never needed it; keep it that way.
