# HSM practice, the signer's gaps, and the chip's option bytes (2026-12-21)

Status: **research. Nothing here is implemented, and nothing was flashed.**
It accompanies [the review of a parallel session's
work](2026-12-21-parallel-session-hsm-review.md), whose two documents said a
number of things about this chip and about ST's software that are not so.
This note is the corrected version: each fact below was read on 2026-12-21
from the source named beside it, not recalled.

## 1. Where the signer stands against HSM practice

| Practice | The signer today | Seen by |
|---|---|---|
| A signature needs a person's approval on the device, bound to the exact request | yes; there is no instruction a host can send to approve | [Review before signing](../stories/review-before-signing.md) |
| An audit log that can be checked for changes | each record carries the hash of the one before it, and `signer-cli audit verify` finds one changed, removed or reordered among those kept. Not signed; nothing anchors the head, so a log cut short at its end verifies | [Verify the audit log](../stories/verify-the-audit-log.md) |
| A key that does not live on the host | in the simulator: a software key, extractable. In the firmware: made from the chip's random generator at every boot, and gone at the next one | [key-storage.md](../key-storage.md) |
| One PIN, with a try counter that locks | one device PIN. In the firmware it is fixed when the image is built | [Talk to the card without the first-party client](../stories/talk-to-the-card-directly.md) |
| Roles: a security officer who administers, an operator who signs, an auditor who reads | none: whoever holds the PIN signs. Nothing administers a device | the threat model's [gaps](../threat-model.md#4-explicit-gaps) |
| Key states and transitions (SP 800-57) | none: a key exists for a run or a boot and has nothing to move to | — |
| A ceremony that makes a device: entropy, PIN, policy, identity | none: every run is a bootstrap | [architecture.md](../architecture.md) |
| Backup, and restore onto another unit | none. With no stored key there is nothing to back up | — |
| Secure boot, and attestation of the running image | none; the roadmap's third milestone | [roadmap.md](../roadmap.md) |
| Known-answer self-tests of the cryptography | none | — |

The gaps are real, and the session's list of them was broadly the right
list. The order it proposed was not. A key lifecycle, a backup, a rotation
and an attestation of a key inventory all presuppose a key that outlives a
boot; a role that may suspend a key presupposes a screen and a gesture for
it; and an anchor for the audit chain presupposes a place the device keeps
something across a reset. All of those are milestone 2 in
[roadmap.md](../roadmap.md), keys in hardware behind an independently
reviewed storage path. Until it exists, each of them would be, as the
session's versions were, a demonstration against a device that stops
existing when the command returns.

Two smaller things can be done before it, and are worth a line in the
roadmap when the owner agrees:

- **The chain's head needs a home.** Until the device keeps its head tag
  somewhere a rewrite cannot reach, an auditor keeps it: it is what
  `signer-cli audit verify` prints for.
- **The random generator's error flags are swallowed.** See §2.5.

## 2. The chip's option bytes: what is dangerous, and what is not

The board is an STM32F469. Its reference manual is **RM0386**, *STM32F469xx
and STM32F479xx advanced Arm-based 32-bit MCUs* (DM00127514, Rev 6). RM0090
is often quoted for it, and its older revisions did name the F469; its
current title (Rev 22, May 2026) is *STM32F405/415, STM32F407/417,
STM32F427/437 and STM32F429/439*. Read RM0386 for this chip.

### 2.1 Readout protection: what each level does

From AN4701, *Proprietary code read-out protection on microcontrollers of
the STM32F4 Series* (DocID027893 Rev 3), §1 and Table 2:

- **Level 0** is the default: everything open, in every boot configuration.
- **Level 1**: no access to flash or backup SRAM — read, erase or program —
  through the debug port, or while booting from SRAM or the system
  bootloader. A read gives a bus error. User code running from flash can
  read and write as normal.
- **Level 2**: level 1, the option bytes frozen, and JTAG, SWV, ETM and
  boundary scan disabled. Irreversible.

**The mass erase is not triggered by attaching a debugger.** It is triggered
by *regressing* the level: reprogramming the option byte from level 1 to
level 0 erases the main flash and backup SRAM (the OTP area is left as it
was). The session's document said of level 1 that "a debug attach forces a
mass erase". It does not: a debug attach is refused. What level 1 costs is
what AN5156, *Introduction to security for STM32 MCUs* (Rev 15), says it
costs: "a risk of service denial caused by a flash memory mass erase,
following a return to RDP level 0". Anyone who can reach the option bytes
can erase the device; nobody can read it that way.

Two operational facts from ST's community note *How to change the readout
protection on STM32F4* (2023): the regression erase can take up to 20
seconds, and a reset before it finishes leaves the RDP byte locked at level
1 with the program gone.

### 2.2 What level 1 does not protect, on this family

- **SRAM stays readable.** AN5156's table of what RDP additionally protects
  lists, for the STM32F4, backup SRAM only. A debugger attached under level
  1 cannot read flash, and can read main SRAM (and, on the F407, CCM):
  shown step by step in *Reading CCM RAM on STM32F407 with Readout
  Protection Level 1* (JayBee, 2026), confirming on the F4 what Obermaier
  and Tatschner showed on the F0 (WOOT 2017). For this project that is the
  whole question: [key-storage.md](../key-storage.md) Option A concedes
  that "the scalar still exists in memory while signing".
- **The level itself can be glitched down.** Public work on this family:
  the NCC Group whitepaper *Microcontroller Readback Protection: Bypasses
  and Defenses* (2020) describes a 6 µs drop of the supply during the boot
  ROM's read of the option bytes downgrading an STM32F205 from level 2 to
  level 1, after which the key was read from RAM; *Glitching in 3D: Low
  cost EMFI attacks* (Ringzer0 Training, 2024) reports a readout-protection
  bypass on the STM32F4 by a targeted electromagnetic pulse; and *Shaping
  the Glitch* (IACR TCHES) reports similar windows on the F3 and F4.
  These need equipment and skill. They are not secret.

What follows is a question for the owner, not a decision: on this chip,
flash with readout protection protects a key against casual readout and
against a stolen board, not against an attacker with glitch equipment; and
level 2, which ST calls "mandatory to implement an application with a
higher security level (such as immutable code)", is permanent and can still
be downgraded with enough effort. That weighs toward Option B or C of
[key-storage.md](../key-storage.md) — a smart card or a secure element,
where the scalar never exists on the host SoC — or, with Option A, toward
keys that are per device, so that one extracted key is one device's loss.
It does not change the roadmap's order.

### 2.3 Tamper, and the backup registers

RM0386, *RTC and RTC backup registers*: "The RTC contains 20 backup data
registers (80 bytes) which are reset when a tamper detection event occurs."
That is what the chip does on a tamper event by itself: it clears 80 bytes
of the backup domain. Anything further — zeroizing a key sector, recording
why — is software that runs afterwards, and has nothing to run on until
there is a key sector. The tamper inputs are alternate functions of two
GPIO pins (RTC_AF1 and RTC_AF2), so the enclosure question the session
raised is a real one, and it is not yet this project's.

### 2.4 ST's secure-boot package, and its licence

X-CUBE-SBSFU is the reference design for a two-stage bootloader on this
family, and the session's document proposed to reuse it because, it said,
"the license is BSD-3". The package's data brief (DB3343 Rev 5), Table 1,
says otherwise. The board support package and the HAL are BSD-3-Clause;
the **Secure Engine, the cryptographic library, the key-management services
and the project examples are under ST's "Ultimate Liberty" licence**
(SLA0048: source available, not open source). [AGENTS.md](../../AGENTS.md)
rules a source-available licence out for this tree. So X-CUBE-SBSFU is a
design to read, not code to take. One thing worth reading in it: AN5056,
*How to integrate the X-CUBE-SBSFU*, says that on the STM32F4 series the
Secure Engine's isolation "relies fully on the fact that a privileged level
of software execution is required", and that the application "must trust
any piece of code running in privileged mode". This family has no TrustZone
and no hardware isolation between a bootloader's secrets and the
application: a bootloader here verifies the application, and the application
can reach everything the bootloader left in memory.

### 2.5 The random generator

The session's document said the STM32F469's RNG "has hardware PLL/UA/NIST
monitors already". What the F4's RNG has, per its manual's error-management
section (RM0090 §24.3, the F4's RNG block),
is two fixed detections: a seed error, when more than 64 consecutive bits
are equal or more than 32 consecutive `01` pairs appear, and a clock error
when PLL48CLK is wrong. The FIPS 140-2 "continuous random number generator
test" — compare each new word with the one before — is left to software,
as is discarding the first word after the generator is enabled. The
configurable health tests of newer RNG blocks (`RNG_HTCRR`, the repetition
count and adaptive proportion tests of SP 800-90B) are not in this one:
AN4230, *Introduction to random number generation validation using the NIST
statistical test suite*, Table 1, lists the STM32F4 among the series that
can be checked against SP 800-22 and **not** against SP 800-90B.

What this firmware does with it is read from the tree. The device's key is
made at every boot from `Rng::fill_bytes` in
`firmware/stm32f469/src/board.rs`, which is embassy-stm32 0.6.0's blocking
path (`src/rng.rs`, the `rng_v1` build that the F4 selects): it loops until
a word is ready; if a sticky error flag is set it resets the generator —
disable, clear the flags, enable, discard the first word — and carries on.
It reports no error, and compares no word with another.

So: the recovery the manual asks for after a seed error is made, and
nothing says it happened. No audit record says the generator was healthy
when the key was made, and the continuous comparison the manual leaves to
software is not done. This is not known to have gone wrong, and the boot
line's `touch`-style evidence cannot show that it did not. It is a small
piece of work — compare each word with the last, count the resets, and say
both in the boot line — and it belongs beside "a hardware RNG for serials
and nonces" in the hardening backlog, with a Renode check.

*Update, 2026-12-30.* Done, as
[`trusted_core::rng`](../../crates/trusted-core/src/rng.rs) and the
firmware's [`device.rs`](../../firmware/stm32f469/src/device.rs)
([architecture.md, §6.1](../architecture.md#61-where-a-devices-key-comes-from)):
each word compared with the last, each reset counted with a bound of three,
a refusal kept; the firmware reads the generator's registers so that an
error flag is reported, not reset unseen; what the generator did when the
key was made is the device's first audit record, not the boot line. Tested
on the host with a scripted generator and under Renode with its model; not
on the board's generator.

### 2.6 Two addresses and one section number

- The 96-bit unique device ID of the STM32F4 is at `0x1FFF7A10` (RM0090
  §39.1; the F2 and F4 share it). The session's document gave
  `0x1FFF7590`, which is the STM32L4's.
- The key states and their transitions are **§7** of NIST SP 800-57 Part 1
  Rev. 5, *Key States and Transitions* (p. 80): pre-activation, active,
  suspended, deactivated, compromised, destroyed. Section 8 is the phases
  (pre-operational, operational, post-operational, destroyed). The session's
  document cited §8.1 for the states. Its table of allowed transitions is
  otherwise faithful to §7's figure, including the transitions the figure
  numbers 1 to 15.

## 3. Standing rules for development boards

The session's rules are right in spirit and are kept, with the correction
above: for all development the board stays at level 0; no script in this
repository programs option bytes, and the gate does not touch them; any
future script that could lives under `scripts/hardware/` behind an explicit
flag and prints the target's protection level first; and the first bring-up
that changes them is on an expendable board, after rehearsing the way back
(connect under reset with BOOT0 high). None of this is a plan to do so:
[labgrid.md](../labgrid.md) governs, and nothing is flashed without an
owner-authorized hardware window.

## Sources

Read on 2026-12-21.

- RM0386, *STM32F469xx and STM32F479xx advanced Arm-based 32-bit MCUs*,
  Rev 6 (May 2024), DM00127514:
  <https://www.st.com/resource/en/reference_manual/rm0386-stm32f469xx-and-stm32f479xx-advanced-armbased-32bit-mcus-stmicroelectronics.pdf>
- RM0090, *STM32F405/415, STM32F407/417, STM32F427/437 and STM32F429/439*,
  Rev 22 (May 2026), §24 (RNG), §39.1 (unique device ID):
  <https://www.st.com/resource/en/reference_manual/rm0090-stm32f4xx-reference-manual-stmicroelectronics.pdf>
- AN4701, *Proprietary code read-out protection on microcontrollers of the
  STM32F4 Series*, DocID027893 Rev 3 (2016):
  <https://www.st.com/resource/en/application_note/an4701-proprietary-code-readout-protection-on-microcontrollers-of-the-stm32f4-series-stmicroelectronics.pdf>
- AN5156, *Introduction to security for STM32 MCUs*, Rev 15 (2026):
  <https://www.st.com/resource/en/application_note/an5156-introduction-to-security-for-stm32-mcus-stmicroelectronics.pdf>
- AN4230, *Introduction to random number generation validation using the
  NIST statistical test suite for STM32 MCUs and MPUs*:
  <https://www.st.com/resource/en/application_note/an4230-introduction-to-random-number-generation-validation-using-the-nist-statistical-test-suite-for-stm32-mcus-and-mpus-stmicroelectronics.pdf>
- AN5056, *How to integrate the X-CUBE-SBSFU STM32Cube Expansion Package*,
  Rev 10 (2026):
  <https://www.st.com/resource/en/application_note/an5056-how-to-integrate-the-xcubesbsfu-stm32cube-expansion-package-stmicroelectronics.pdf>
- X-CUBE-SBSFU data brief, DB3343 Rev 5 (2019), Table 1 (licences):
  <https://www.mouser.com/pdfDocs/x-cube-sbsfu.pdf> (a distributor's copy of ST's data brief)
- *How to change the readout protection on STM32F4*, STMicroelectronics
  Community (2023):
  <https://community.st.com/t5/stm32-mcus/how-to-change-the-readout-protection-on-stm32f4/ta-p/49410>
- Obermaier and Tatschner, *Shedding too much Light on a Microcontroller's
  Firmware Protection*, USENIX WOOT 2017:
  <https://www.usenix.org/system/files/conference/woot17/woot17-paper-obermaier.pdf>
- NCC Group, *Microcontroller Readback Protection: Bypasses and Defenses*
  (2020):
  <https://www.nccgroup.com/media/cvkiugpx/ncc-group-whitepaper-microcontroller-readback-protection.pdf>
- *Glitching in 3D: Low cost EMFI attacks*, Ringzer0 Training (2024):
  <https://ringzer0.training/glitching-in-3d-low-cost-emfi-attacks/>
- *Shaping the Glitch*, IACR Transactions on Cryptographic Hardware and
  Embedded Systems: <https://tches.iacr.org/index.php/TCHES/article/view/7390>
- *Reading CCM RAM on STM32F407 with Readout Protection Level 1* (2026):
  <https://www.jaybee.cz/software/stm32f407-ccm-readout-rdp1>
- NIST SP 800-57 Part 1 Rev. 5, *Recommendation for Key Management, Part 1:
  General* (May 2020), §7: <https://doi.org/10.6028/NIST.SP.800-57pt1r5>
- embassy-stm32 0.6.0, `src/rng.rs` (the blocking path and its reset).
