# Bootloaders and release signing for Amperstrand firmware (2026-12-21)

Status: **research. No decision is taken here, nothing is implemented, and
nothing was flashed.** It follows [the note on this chip's option
bytes](2026-12-21-hsm-practice-and-option-bytes.md) and answers three
questions the owner asked: whether Specter's bootloader is good, whether to
keep it as an option, and what a shared "signed and locked" scheme for the
Amperstrand firmware projects would look like. Everything asserted below
was read on 2026-12-21 from the source named beside it.

## 1. The short answer

- **Specter's bootloader is well designed and carefully built, and it is
  the best-documented example of using this board's protection without
  locking yourself out.** It is also a C program tied to its own product:
  ST's HAL, a FAT32 driver over an SD card, a flash map chosen to suit
  MicroPython, and a Bitcoin-specific signing format. Its firmware "has
  not undergone an external security audit", in its own security model's
  words.
- **Keep it as an option; do not make it the base.** It is the fastest way
  to get a signed-update path on this exact board, and the way back is a
  tested command. The price is everything this firmware is not: C, a
  second HAL, a card slot as the only update path, and 272 KiB of flash —
  a start-up code and two bootloader copies — laid out for another product.
- **For Rust firmware the real choice is among three:** MCUboot's image
  format and signing tooling, `embassy-boot`, or a small verifier of our
  own around the manifest this signer already signs. They differ less in
  cryptography than in what they assume about the device.
- **`embassy-boot` runs on this chip unchanged.** It does not list the F4,
  so that was tried rather than assumed: a bootloader and two applications
  built with the versions this firmware already uses, on this repository's
  Renode platform, swap an update in, put the old application back after an
  unconfirmed trial, and settle. The one adaptation is where the partitions
  go (§5). It supplies the swap; release authenticity still comes from
  elsewhere.
- **"Compatible with existing Specter-DIY owners" has three meanings, and
  only two are ours to give** (§8). The same board, yes. The same update
  path and file format, yes. Installing in place on a stock device: only if
  Specter's own maintainers sign the release, because a stock bootloader
  requires two of their signatures.
- **The part worth sharing across projects is the signed manifest and the
  key policy, not the bootloader.** The STM32F469 projects, the `stm32f4xx-hal`
  project, and the ESP32 projects should verify the same release with
  different code. §9 says which bootloader fits each, and why the shared
  crate cannot live in this repository.

## 2. Specter's bootloader, as it is

Source: `cryptoadvance/specter-bootloader` at `main` (created June 2020,
last push 2026-04-08, "bump bootloader version to 1.0.2 for key rotation
upgrade"; one tag, `v1.0.0`; MIT) and its `doc/bootloader-spec.md`.

### 2.1 How it boots

| Flash (STM32F469NI, 2 MiB) | Sectors | Address | Size |
|---|---|---|---|
| Start-up code, never updated | 0 | `0x08000000` | 16 KiB |
| Key storage | 1 | `0x08004000` | 16 KiB |
| MicroPython internal file system | 2–4 | `0x08008000` | 96 KiB |
| Main firmware | 5–21 | `0x08020000` | 1664 KiB |
| Bootloader, copy 1 | 22 | `0x081C0000` | 128 KiB |
| Bootloader, copy 2 | 23 | — | 128 KiB |

1. The **start-up code** checks up to two copies of the bootloader (an
   integrity record and its CRC, then the code's CRC) and runs the one that
   passes with the higher version. If neither passes, it stops with an LED
   pattern.
2. The **bootloader** checks the main firmware's integrity record, then its
   CRC, and jumps to it. Without a record (a blank device, or a failed
   verification) it stops.
3. An **upgrade file** on an SD card (`specter_upgrade*.bin`, FAT32, root
   directory) carries sections `main`, `boot` and last `sign`. The
   bootloader reads the headers, refuses unknown sections, requires a later
   version than what is installed, verifies the signature **from the bytes
   it has written to flash**, and only then writes the integrity record.

### 2.2 How it signs

- ECDSA over secp256k1 with SHA-256. Each section is hashed with its
  header, the hashes are hashed again, mapped to 5-bit groups and rendered
  as a Bech32 string whose human-readable part names the sections and
  versions; that string is signed with the Bitcoin "signed message"
  construction. The point is that a hardware wallet can sign a release
  offline.
- Thresholds: a release needs some minimum number of valid signatures;
  **vendor** keys may sign the bootloader and the firmware, **maintainer**
  keys the firmware only. Keys are compiled into the bootloader, so new
  keys are added and compromised ones revoked by issuing a new bootloader.
- Downgrades are refused through a version record kept with the firmware.

### 2.3 How it protects itself

- `READ_PROTECTION=1 WRITE_PROTECTION=1` are compile-time settings. The
  bootloader raises the readout level itself at boot, and only ever
  upwards. Level 2 is `#if 0` in the source.
- The bootloader write-protects the sectors of the start-up code, of itself
  and of the firmware, and lifts that protection around an update.
- The way back is `openocd -f openocd.cfg -f ocd-unlock.cfg`, which is
  `flash protect 0 0 last off` then `stm32f4x unlock 0`: the chip is erased
  and left unprotected. Details are in [the option-bytes note](2026-12-21-hsm-practice-and-option-bytes.md#3-standing-rules-for-development-boards).

### 2.4 The engineering behind it

- Unit tests in Catch2 (`test/`), a `testbench` platform that runs the
  bootloader on a desktop, and known-answer tests for SHA-2, secp256k1 and
  Bech32 (`core/bl_kats.c`), which the bootloader runs on every start
  (`core/bootloader.c:1447`)
- Test vendor and maintainer keys are in the repository; the production
  key file holds public keys only; a builder's own keys go in a directory
  that is not committed.
- Reproducible builds are documented for the firmware.

### 2.5 What to hold against it

- **The running firmware is not re-verified.** The signature is checked
  once, when the firmware is written; afterwards a CRC is trusted. That is
  sound only while the flash cannot be written from outside, which is the
  write protection's job — and off, by default, on a development board.
- **It is one chip, one board and one product.** ST's HAL, FatFs and
  libsecp256k1 as submodules; the SD card is the only update path; the
  layout above is fixed. Its signing format is designed around Bitcoin
  wallets and cannot be produced with general-purpose tooling.
- **No audit.** `docs/security-model.md`: "The firmware has not undergone an
  external security audit." The same model is honest about the limit every
  scheme on this chip shares: an attacker who erases the chip can install
  their own bootloader and firmware, producing a device that *looks* like
  yours; what they cannot do is keep your secrets while doing it.
- **For this firmware it would need work that is not done:** a second link
  at `0x08020000` with the vector table moved, the app starting from the
  state the HAL bootloader leaves the chip in (clocks, caches,
  peripherals), and a tool to build signed upgrade files. None of that has
  been tried.

## 3. What the chip allows, in one paragraph

The STM32F469 has no root of trust in ROM. After reset the first
instruction comes from flash. The bootloader in ROM (AN2606, Rev 71: "its
main task is to download the application program to the internal flash
memory") has a command set, in AN3155 (Rev 22), that reads, writes, erases,
protects and jumps — fifteen commands, and none verifies a signature. Its
Readout Unprotect command erases the whole memory, like the debug port's
regression. So "secure boot" here means code in flash
checking other code in flash, and the security of that is the security of
the checker: write protection so it cannot be replaced in place, readout
protection so the regression that removes write protection also erases
everything. That is true of every option below, and it is why the
protection settings matter as much as the cryptography. The ESP32 is the
contrast, and it matters for the TollGate, Bolt and Nucula boards: there
the ROM verifies the second-stage bootloader's signature against a key
digest in eFuse (Secure Boot v2: RSA-3072, or ECDSA-P-256 on the C5, C6,
H2 and P4; up to three keys, revocable), and the application is verified
on every boot and on every update.

## 4. The options, side by side

| | Specter bootloader | MCUboot | `embassy-boot` | A verifier of our own |
|---|---|---|---|---|
| Language and stack | C; ST HAL, FatFs, libsecp256k1 | C (`boot/bootutil`) with a port per OS; Python tooling | Rust; `embedded-storage`, `embassy_crypto` | Rust; whatever each firmware already uses |
| Licence | MIT | Apache-2.0 | Apache-2.0 OR MIT | ours |
| Who stands behind it | Crypto Advance, for one product | "an open governance project" with a charter and a member list; Zephyr, NuttX, Mynewt, Mbed OS, Espressif, Infineon, ThreadX ports | the Embassy project | the owner |
| Upgrade strategy | file on SD card; verify after writing | swap (offset, move, scratch), overwrite-only, direct-xecute-in-place, RAM-load | A/B by swapping pages between an active and a DFU partition, with a state partition | to choose: simplest is "verify the new image in a second slot, then copy" |
| Trial boot and revert | no | yes: a test swap is reverted unless the new image confirms itself | yes: the same | to build |
| Running image verified on every boot | no (CRC only) | can be: the Zephyr guide asks you to "decide if the primary slot should be validated on every boot" | no: "signatures are normally conveyed with the firmware to be updated and not written to flash" | our choice |
| Signatures | ECDSA secp256k1 over a Bech32 message | RSA-2048 and RSA-3072 (PSS), ECDSA, Ed25519; SHA-256, 384, 512 | Ed25519 (`ed25519-dalek` or `salty`); P-256 and P-384 in its verification module | what the signer emits today: ECDSA P-256, DER |
| Encrypted images | no | yes (AES-128/256-CTR; RSA-OAEP, AES-KW, ECIES, X25519 key wrapping) | no | no |
| Anti-rollback | version record | security counter in the image, checked against protected storage | no | the manifest's `counter` |
| Updating the bootloader | yes, signed like firmware, two copies | no mechanism for it in the design document | no | to design: two copies, as Specter does |
| Project or vendor identity in the image | platform check | TLVs reserved for a vendor and a device-class identifier | no | to add to the manifest |
| Transport | SD card | whatever the OS provides; serial recovery with MCUmgr | none by design: "the bootloader does not provide any network capabilities" | ours: the CCID class |
| Fits this firmware as it is | no: link at `0x08020000`, start after the HAL, build its files | the application must carry its image header and trailer | yes, unchanged (§5): the F4 is not on its supported list, and the swap must live in the chip's 128 KiB erase region | yes |
| Provable here without hardware | not tried | its own simulator stress-tests power loss during a swap; under Renode not tried | **done**: swap, trial and revert under Renode, with a script that refuses a wrong device (§5) | yes: the logic is one crate with host tests, then Renode |
| Readout and write protection | handled, opt-in, level 2 compiled out | left to the port | left to the firmware | to copy from Specter |

Also considered and set aside:

- **`mcu-tools/mcuboot-rs`**, MCUboot rewritten in Rust: "more a proof of
  concept"; its own list of what remains begins with "Other types of
  verification, such as signatures"; last pushed November 2023.
- **`microtun/microtun-boot`**, a Rust bootloader for MCUboot's on-flash
  format with a post-quantum signature: created 2026-11-23, "an
  experimental prototype", and its licence was not identified.
- **X-CUBE-SBSFU**: its licence rules it out as code
  ([the option-bytes note, §2.4](2026-12-21-hsm-practice-and-option-bytes.md#24-sts-secure-boot-package-and-its-licence)).
- **Trusted Firmware-M**: AN5156's table of security features lists it
  as absent from the STM32F4 (it is built on Armv8-M TrustZone, and the
  Cortex-M4 has none).

## 5. `embassy-boot` on the F469, probed

The question was whether it "could fairly easily be adapted to F4". It needs
no adapting, and the one thing to get right is the layout. The experiment is
kept with its script and its evidence in
[experiments/2026-12-21-embassy-boot-f469](experiments/2026-12-21-embassy-boot-f469/README.md);
`run.sh` there builds and runs it and exits non-zero unless the emulator says
what follows. Everything in this section is from that run.

**What ran.** `embassy-boot-stm32` 0.8.0 with `embassy-stm32` 0.6.0 — the
version this firmware is already on, `stm32f469ni` — on this repository's
Renode platform. The bootloader is embassy's own STM32 example with the chip
changed and a console line added; the application is an ordinary blocking
embassy program built twice. Unchanged crates.

```
BOOTLOADER: nothing to do, booting the application
APPLICATION v1: running for the first time; marking the DFU slot as an update and starting again from the bootloader
BOOTLOADER: an update was pending; the two slots are swapped, booting what is now in the active one
APPLICATION v2: TRIAL boot, after the swap; I do not confirm myself, and start again from the bootloader
BOOTLOADER: an update was pending; the two slots are swapped, booting what is now in the active one
APPLICATION v1: I am back: the trial was not confirmed and the bootloader reverted to me
APPLICATION v1: I confirm myself; nothing more to do
```

The bootloader is 18,656 bytes of flash; an application with the updater in
it, 14,436. With one mutation — the trial made to confirm itself — the
script refuses the run, so the transcript is not a formality.

**The one adaptation: where the partitions go.** The F469's flash is not
uniform, and `embassy-stm32` says so: bank 1 is three flash regions, of
16 KiB sectors (four), one 64 KiB sector, and seven 128 KiB sectors. The
swap moves whole erase pages between the active and the DFU partition and
takes the page size from the flash object it is handed. So the three
partitions the bootloader manages must sit in one region, on that region's
boundaries, and the linker symbols that name them must be offsets into it:

| Partition | Address | Size |
|---|---|---|
| bootloader | `0x08000000` | 128 KiB (the four 16 KiB sectors and the 64 KiB one) |
| state | `0x08020000` | 128 KiB |
| active | `0x08040000` | 256 KiB |
| DFU | `0x08080000` | 384 KiB |

Bank 2 has the same shape and is spare.

**Pros**

- Rust, and the stack this firmware is already on: no second HAL, no C
  toolchain, no Zephyr, no new licence.
- Power-fail-safe by construction: the swap is resumable, and a new image
  that does not confirm itself is put back — the property MCUboot also has
  and Specter's bootloader does not.
- Small, and provable here without hardware: the whole cycle runs under
  Renode in a minute, in the shape this repository's lanes already use.
- It can verify a signature before swapping an update in, with Ed25519 or
  P-256 from `embassy_crypto` (not exercised by the probe).

**Cons**

- **The layout is the price.** An application of at most two pages (256 KiB
  less its trailer) costs 768 KiB of the bank's 896 KiB of uniform sectors.
  A larger one needs both banks' uniform regions, which was not attempted.
  The signer's image with the panel is 142 KiB, so it fits today.
- **Every update moves almost everything.** Each swap erases and rewrites
  every page of the active slot and all but the first page of the DFU slot.
  On this chip the pages are 128 KiB, so that is slow and costs erase
  cycles; MCUboot's design document weighs the same cost when it sizes its
  scratch area.
- **It is a swap, not a scheme.** No anti-rollback counter, no project
  identity, no encrypted images, no way to update the bootloader itself, and
  the running image is not re-verified on later boots. All of that is what
  the manifest and the key policy of §7 are for.
- **The F4 is not on its supported list**, so nothing upstream tests it. A
  release of `embassy-stm32` that changed the region layout would break the
  linker script silently; the experiment's script would say so.
- **Two sharp edges**, both documented and both met on the way: the buffers
  handed to the state and updater objects must be exactly the flash's write
  size, or the program asserts; and `prepare` reports the state it found,
  which is the same word after a swap and after a revert.
- **Not everything can be shown here.** Renode's F4 platform has nothing at
  the boot alias, so a true software reset cannot be emulated and the probe
  starts again by jumping to the bootloader; the board is the only place
  that can show a reset into it.

## 6. What the sources agree on

These hold for every option above, and for whatever the owner picks.

1. **Never be without a bootable image.** MCUboot's test swap and revert,
   and embassy-boot's "the operation can be reversed if the update is
   interrupted or the new firmware does not flag that it booted
   successfully", are the same rule: verify the new image *before*
   trusting it, keep the old one until the new one has run, and be able to
   resume or back out at any power cut.
2. **Refuse to run what fails.** MCUboot: "MCUboot hangs rather than
   booting an invalid or compromised image." Specter: no integrity record,
   no boot. There is no "boot it anyway".
3. **Anti-rollback is a counter the device keeps**, in storage a host
   cannot lower: MCUboot's security counter, Specter's version record, the
   `counter` of this repo's manifest.
4. **The checker is the smallest, least-changed code on the device.**
   Specter's start-up code never changes; its bootloader changes only
   through itself, in two copies. MCUboot's core is a library so that it
   can be unit-tested without hardware.
5. **A public key in the bootloader, a private key that never is.**
   Specter: new keys are added and compromised keys revoked by issuing a
   new bootloader. Espressif: three keys in eFuse, each revocable. Both
   support more than one signer.
6. **A development key is public and labelled.** Specter keeps test keys in
   its repository and production public keys only. A development key
   should be a real generated keypair, not a pattern: an all-zero scalar is
   not a valid P-256 or secp256k1 private key at all, so it would not
   exercise the path production takes. The image that trusts a development
   key should say so at boot, and a gate should refuse it in a production
   image, as this gate refuses the test features.
7. **Test the cryptography at boot.** Specter's known-answer tests.
8. **Sign a reproducible build.** Otherwise two builders of one source
   produce two images and only one is signed.
9. **Flash only what changed.** probe-rs erases sector by sector by
   default (`do_chip_erase = false`; `--chip-erase` is opt-in), so loading
   an application leaves a bootloader in other sectors in place.
10. **Keep the logic where it can be tested.** MCUboot splits `bootutil`
    from the final jump "to enable unit testing of the bootloader";
    mcuboot-rs makes the same point ("builds just fine on a Linux machine,
    where `cargo test` is able to run the unit tests"). Then the chip, under
    Renode.

## 7. A scheme for every Amperstrand project (a proposal)

The owner's aim: firmware for the signer, `ccid-firmware-rs`, `microfips`,
`micronuts`, `specte-rs` and the ESP32 boards is signed and locked, with
one release key policy. What can be shared, and what cannot:

- **Shared: the manifest and the policy.** [firmware-signing.md](../firmware-signing.md)
  already specifies a signed release manifest for this device to sign after
  showing it on its display: target, release, image length, image hash and
  a rollback counter. That is the trust anchor this project exists to
  provide, and it is already the "release step" of the README's use cases.
  To serve several projects it needs a **project identifier** distinct from
  the hardware target (so one project's release cannot be installed as
  another's), and a **key identifier or threshold** (so a key can be
  changed without recalling every device).
- **Per project: the verifier.** A small `no_std` crate — a strict manifest
  parser, a signature check against the key set compiled into the image, a
  hash of the image read back from flash, a comparison of the counter with
  a monotonic store, then the jump — with host tests, and per project a
  few dozen lines that read flash, keep the counter and jump. That is the
  same shape as `trusted-core`: logic proven on the host, then under
  Renode, then on the board.
- **Per chip: the protection.** On the STM32F469, Specter's policy (raise
  the readout level at boot, write-protect the checker, level 2 compiled
  out, a documented unlock). On the ESP32, the ROM's Secure Boot v2 with
  the ESP-IDF second-stage bootloader — the Rust on ESP book says that
  today "only ESP-IDF Bootloader is supported as a second stage bootloader"
  and that direct boot has "no … secure boot".
- **Two key sets, never one.** A development keypair committed to the
  repository, trusted by development images that say so; and production
  public keys compiled into production images, with the private key kept on
  the signer once its key storage exists. The gate refuses a development
  key in a production image.

Which bootloader verifies the manifest is a separate decision, and §9 says
what fits each project. It can be made on evidence: `embassy-boot` has been
run against this firmware's platform under Renode (§5), which cost no
hardware and no option bytes, and the others can be too.

## 8. What compatibility with Specter-DIY owners would mean

The owner's reason for keeping Specter's bootloader as an option is the good
one: people already own the board. "Compatible" can mean three things, and
they cost different amounts.

1. **The same board.** Already true: `specte-rs` and this firmware run on
   the same chip and the same board support package, and so does Specter's
   firmware. No bootloader is involved.
2. **The same update path and file format.** Specter's firmware is a "main
   firmware" at `0x08020000`, installed from a signed `specter_upgrade_*.bin`
   on an SD card. A Rust wallet linked for that address and packaged with
   Specter's own tools (`make-initial-firmware.py`,
   `upgrade-generator.py`) installs on any board whose bootloader trusts the
   signing key, and is updated the way its owner already knows. The format
   is documented and MIT. What it costs is in §2.5: the start-up code, the
   two bootloader copies and the key-storage sector are Specter's layout,
   and the card slot is the only way in.
3. **Installing in place on a stock device.** That needs a signature set the
   device already trusts, and a stock one trusts only Specter's. The
   production key file (`keys/production/pubkeys.c`) holds four vendor keys
   and three maintainer keys — k9ert, Mike and Stepan — with a threshold of
   **two** signatures for a bootloader and **two** for a main firmware. So
   an owner's device installs specte-rs without being opened only if two of
   Specter's keys sign it. That is a relationship to ask for, not a step to
   build.

Without those signatures the path for an owner is the one Specter documents
for everyone (`doc/selfsigned.md`): build the bootloader with one's own
public key, flash it over SWD, then sign and flash the firmware. On a device
with readout protection on, flashing the bootloader means the unlock first,
which erases the device — an owner would move their wallet keys off before.
Specter's advice there is the right order, and the same as this note's:
first a bootloader with no protection at all, flash it, sign and flash the
firmware, see that signing works, and only then build with the protections.

So the Specter option is best read as **a second link shape of one code
base**, the way this firmware has a panel shape and a console shape: linked
at `0x08020000` it is a Specter main firmware; linked at `0x08040000` it is
an embassy-boot application. Whether the first is worth carrying depends on
whether two Specter signatures can be had, and on whether an embassy
application starts correctly from the state Specter's ST-HAL bootloader
leaves the chip in, which nobody has tried.

## 9. Which bootloader for which project

The projects differ in what they are built on and under which licence, and
that decides more than taste does. Read from each repository's manifest on
2026-12-21:

| Project | Built on | Licence | What verifies its release |
|---|---|---|---|
| `signer` | embassy-stm32 0.6.0, `stm32f469ni`, the BSP | GPL-2.0-or-later | `embassy-boot` for the swap (probed, §5), with the manifest verifier of §7 added; Specter's as an alternative link shape only if ever wanted |
| `specte-rs` | **the same** embassy-stm32 0.6.0, `stm32f469ni`, the same BSP at the same revision | MIT | both work: **Specter's bootloader, with specte-rs as its main firmware**, for owners (§8); and `embassy-boot`, as for the signer. Two link shapes of one code base |
| `ccid-firmware-rs` | a fork of `stm32f4xx-hal` | GPL-2.0-or-later | not `embassy-boot-stm32`: it would bring a second HAL for the same chip. The core crate `embassy-boot` is HAL-independent and works over `embedded-storage`, if that HAL's flash driver speaks it (not checked); or MCUboot built with Zephyr for this board; or the manifest verifier alone |
| `microfips` | embassy-executor with `esp-hal`, in crates per ESP32; "on STM32F469" in its description | MIT | on its ESP32 crates, the ROM's Secure Boot v2; on the F469, as the signer |
| `micronuts` | `cortex-m-rt`, embassy-time, a core with per-board members | 0BSD | whatever each board's member uses; from this scheme, the manifest verifier only |
| the ESP32 boards (`bolty-rs`, `nucula`, the TollGate boards) | ESP-IDF's second-stage bootloader with Rust on top | each its own | the ROM's Secure Boot v2: RSA-3072 on the S3 and C3, ECDSA-P-256 also on the C5, C6, H2 and P4. A real root of trust, which the F469 lacks |

Should they be different? **The bootloader, yes; the release, no.** Each
project should boot through whatever its stack already has a proven path
to, and every project should accept the same signed manifest from the same
signing device. That is also what the ecosystem does: MCUboot's format is
shared by Zephyr, NuttX, Mynewt and Espressif's ports while each port is its
own code, and on the ESP32 the ROM verifies the second-stage bootloader,
which verifies the application.

One constraint decides where the shared code lives. A crate in this
repository is GPL-2.0-or-later; `specte-rs` is MIT, `microfips` MIT and
`micronuts` 0BSD, and none of them can take GPL code into its image without
changing what it is. The signer and `ccid-firmware-rs` can share freely.
So the manifest and its verifier — small, `no_std`, needing only a flash
read and `sha2` and `p256` — should be published once, under MIT OR
Apache-2.0, in a repository of their own or beside the board support
package, and every project should depend on it from there. This repository
would depend on it too: it is the device that signs.

## 10. What this note does not know

- Specter's bootloader was not built, and this firmware was not booted from
  it. Whether an embassy application starts correctly from the state its
  HAL leaves is untested.
- For `embassy-boot` on the F4, §5 is the limit of what is known: the swap,
  the trial and the revert ran under Renode; a true reset into the
  bootloader, signature verification, an application larger than two pages,
  and the board did not.
- Whether `ccid-firmware-rs`'s HAL has a flash driver that speaks
  `embedded-storage` was not looked at.
- Whether an embassy application starts correctly from the state Specter's
  bootloader leaves the chip in was not tried.
- MCUboot was not built for this board. Zephyr maintains a board
  definition for it (`stm32f469i_disco`, status "Maintained"), so it can be;
  it would add the Zephyr toolchain to the build.
- `microtun-boot`'s licence and code were not read.
- What "locked" can mean on this chip against an attacker with glitch
  equipment is in [the option-bytes note, §2.2](2026-12-21-hsm-practice-and-option-bytes.md#22-what-level-1-does-not-protect-on-this-family),
  and it is not a claim any bootloader here changes.

## Sources

Read on 2026-12-21.

- `cryptoadvance/specter-bootloader`: `README.md`, `doc/bootloader-spec.md`,
  `doc/remove_protection.md`, `doc/selfsigned.md`,
  `platforms/stm32f469disco/bootloader/bl_syscalls.c`,
  `core/bootloader.c`, `core/bl_kats.c`, `test/`:
  <https://github.com/cryptoadvance/specter-bootloader>
- `cryptoadvance/specter-diy`: `docs/security-model.md`,
  `docs/data-storage.md`, `docs/reproducible-build.md`, `build_firmware.sh`:
  <https://github.com/cryptoadvance/specter-diy>
- MCUboot: overview (<https://docs.mcuboot.com/>), bootloader design
  (<https://docs.mcuboot.com/design.html>), building with Zephyr
  (<https://docs.mcuboot.com/readme-zephyr>), repository and licence
  (<https://github.com/mcu-tools/mcuboot>). Documentation for release
  v2.4.0; the repository was at 2.6.0-dev.
- `mcu-tools/mcuboot-rs`: <https://github.com/mcu-tools/mcuboot-rs>; and
  David Brown, *Starting mcuboot-rs*:
  <https://www.davidb.org/post/2023/mcuboot-rs-start>
- `microtun/microtun-boot`: <https://github.com/microtun/microtun-boot>
- Embassy: the bootloader chapter of the book
  (<https://github.com/embassy-rs/embassy/blob/main/docs/pages/bootloader.adoc>),
  `embassy-boot` (<https://docs.rs/embassy-boot>),
  `embassy-boot-stm32`
  (<https://github.com/embassy-rs/embassy/tree/main/embassy-boot-stm32>).
- Zephyr: the `stm32f469i_disco` board
  (<https://docs.zephyrproject.org/latest/boards/st/stm32f469i_disco/doc/index.html>).
- Espressif: Secure Boot v2 for the ESP32-C6 and the ESP32-C3
  (<https://docs.espressif.com/projects/esp-idf/en/latest/esp32c6/security/secure-boot-v2.html>,
  <https://docs.espressif.com/projects/esp-idf/en/latest/esp32c3/security/secure-boot-v2.html>);
  the Rust on ESP book on bootloaders
  (<https://docs.espressif.com/projects/rust/book/application-development/bootloader.html>)
  and `esp-bootloader-direct-boot`
  (<https://docs.espressif.com/projects/rust/esp-bootloader-direct-boot/latest/>).
- probe-rs: `probe-rs-tools/src/bin/probe-rs/util/common_options.rs`
  (`chip_erase`), the default `cargo-embed` configuration
  (`do_chip_erase = false`), `probe-rs/src/flashing/erase.rs`:
  <https://github.com/probe-rs/probe-rs>
- ST: AN2606 Rev 71, *Introduction to system memory boot mode on STM32
  MCUs* (the ROM bootloader: <https://www.st.com/resource/en/application_note/an2606-introduction-to-system-memory-boot-mode-on-stm32-mcus-stmicroelectronics.pdf>),
  and AN3155 Rev 22, *How to use the USART protocol in the bootloader on
  STM32 MCUs* (its command set:
  <https://www.st.com/resource/en/application_note/an3155-usart-protocol-used-in-the-stm32-bootloader-stmicroelectronics.pdf>).
  AN5156 Rev 15, *Introduction to security for STM32 MCUs*, its table of
  security features per series.
