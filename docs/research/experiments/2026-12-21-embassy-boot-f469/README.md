# embassy-boot on an emulated STM32F469 (2026-12-21)

An experiment, kept so that its claim can be re-run. It answers one question
from [the bootloader research of the same
day](../../2026-12-21-bootloaders-and-release-signing.md): does
`embassy-boot` — which does not list the F4 among the families it supports —
run on this chip unchanged? It does. `run.sh` builds a bootloader and two
applications with the versions this firmware already uses, puts them on the
signer's own Renode platform, and checks what the emulator says.

```
docs/research/experiments/2026-12-21-embassy-boot-f469/run.sh
```

It needs Renode 1.16.1 on the `PATH`, the toolchain the repository pins, and
its `llvm-tools` component (for `objcopy`). It takes about a minute warm.
It exits non-zero unless the console says exactly what is printed below and
the emulator holds what the last three lines say.

## What it shows

The run of 2026-12-21 (`evidence/run-2026-12-21.txt`):

```
BOOTLOADER: nothing to do, booting the application
APPLICATION v1: running for the first time; marking the DFU slot as an update and starting again from the bootloader
BOOTLOADER: an update was pending; the two slots are swapped, booting what is now in the active one
APPLICATION v2: TRIAL boot, after the swap; I do not confirm myself, and start again from the bootloader
BOOTLOADER: an update was pending; the two slots are swapped, booting what is now in the active one
APPLICATION v1: I am back: the trial was not confirmed and the bootloader reverted to me
APPLICATION v1: I confirm myself; nothing more to do
boot: 18656 bytes of flash
app: 14436 bytes of flash
embassy-boot-f469: no panic; the CPU is in the application; the state partition says boot, its progress erased
embassy-boot-f469: embassy-boot swapped an application in, put the old one back after an unconfirmed trial, and settled: on an emulated chip
```

Read line by line: the bootloader boots v1 from the active slot. v1 marks
the DFU slot as an update and starts again. The bootloader swaps the two
slots page by page and boots v2, which does not confirm itself. The
bootloader swaps back, boots v1, and v1, seeing that it was reverted,
confirms itself. Nothing was changed in `embassy-boot` or `embassy-boot-stm32`;
the bootloader is embassy's own STM32 example with the chip changed and a
console line added.

The check refuses a wrong device. With one mutation — the trial application
made to confirm itself — it fails
(`evidence/mutation-trial-confirms-itself.txt`): v2 then stays, and there
is no revert to see.

## How it is laid out

The chip's flash is not uniform, and that is the whole adaptation.
`embassy-stm32` 0.6.0 exposes bank 1 as three flash regions with one erase
size each (read from the generated code for `stm32f469ni`):

| Region | Sectors | Address | Size | Erase size |
|---|---|---|---|---|
| `bank1_region1` | 0–3 | `0x08000000` | 64 KiB | 16 KiB |
| `bank1_region2` | 4 | `0x08010000` | 64 KiB | 64 KiB |
| `bank1_region3` | 5–11 | `0x08020000` | 896 KiB | 128 KiB |

`embassy-boot` swaps whole erase pages between the active and the DFU
partition, and takes the page size from the flash object it is given, so the
three partitions it manages must be one region with one erase size. They are
put in `bank1_region3`, on 128 KiB boundaries, and the linker symbols that
name them are made offsets into that region, which is what
`from_linkerfile_blocking` expects. Bank 2 has the same shape and is unused
here.

| Partition | Address | Size | Sectors of 128 KiB |
|---|---|---|---|
| bootloader | `0x08000000` | 128 KiB | 0–4 (the 16 and 64 KiB ones) |
| state | `0x08020000` | 128 KiB | 1 |
| active | `0x08040000` | 256 KiB | 2 |
| DFU | `0x08080000` | 384 KiB | 3 (one more than active, as the swap needs) |

So on this chip an application of up to two pages (256 KiB, less its
trailer) costs 768 KiB for the pair and the state, out of 896 KiB in the
bank's uniform region. A larger application needs both banks' uniform
regions, which this experiment does not attempt.

## What it does not show

- **Nothing about the board.** The panel, the real flash timings, and the
  real reset are not modelled. Under Renode a swap takes about as long as
  the emulator takes to move the bytes; on the chip each page is erased and
  programmed for real.
- **A true reset.** On the chip a software reset fetches the vector table
  through the boot alias at address 0. Renode's F4 platform has nothing at 0
  (the emulator starts the CPU at the entry point of the ELF it is given),
  so a `SCB::sys_reset()` halts the emulated CPU. The applications start
  again by jumping to the bootloader's vector table instead: the same boot
  path minus the reset. That a board resets into this bootloader is not
  shown here.
- **Signature verification.** The probe enables none: the bootloader swaps
  whatever is in the DFU slot. `embassy-boot`'s verification (`verify_update`
  in the bootloader, `verify_and_mark_updated` in the application) was not
  built or run.
- **Erased flash.** Renode's flash reads `0x00` where it has never been
  erased; a chip reads `0xFF`. It did not matter here because the state
  sector is erased before its first write. A probe that relied on reading
  an untouched partition as erased would be misled.
- **How a new image reaches the DFU slot.** The DFU image is loaded by the
  script. Writing it through `FirmwareUpdater::write_firmware` and fetching
  it over a transport were not exercised.

## What was learned about the release on the way

- `embassy-boot-stm32` 0.8.0 and `embassy-stm32` 0.6.0 were published the
  same day, and the former requires the latter: they are a matched pair, and
  this firmware is already on it. Embassy's example on its `main` branch is
  ahead of both (other constructor names, other fields).
- The buffers handed to `BlockingFirmwareState` and
  `BlockingFirmwareUpdater` must be **exactly** the flash's write size (4
  bytes here) and aligned; a wrong size is an assertion at run time. The
  documentation says so; the first draft of this probe did not read it.
- `BootLoader::prepare` reports the state it **found**, which is `Swap` both
  when it swapped an update in and when it swapped the old application back.
  An application tells the two apart afterwards from the state partition:
  `Swap` when it is the new image on trial, `Revert` when it was put back.
  The first draft of this probe got that wrong, ping-ponged the two
  applications, and blamed the bootloader.
- Building inside this tree, the repository's own cargo configuration links
  the Cortex-M runtime script for this target; a crate that links it too
  defines every memory region twice. The build scripts here check the flags
  cargo hands them first.
