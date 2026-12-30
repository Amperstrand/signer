# A home on the device for the audit chain's head (design note)

Status: **design note**. Nothing on this page is built: the reserved
sector, the record format and the ways of reading the head do not exist,
and the storage path is reserved for independent review
([roadmap.md, §2](roadmap.md#2-hardware-backed-key-storage--next)). The
page describes what *would be* and says so throughout; what *is* is cited to
the code and to the pages that own it. It is the design that
[#38](https://github.com/Amperstrand/signer/issues/38) asks for before any
implementation, and it does not change an option byte or touch readout
protection.

## 1. What is

- **The chain.** A record's tag is `SHA-256(tag of the record before it ‖
  the record's whole line)`, and the first record a terminal writes says
  thirty-two zero bytes before it (`GENESIS_TAG`;
  `crates/trusted-core/src/audit.rs`, `chain_tag` and `verify_chain`).
  `verify_chain_from(head, lines)` verifies the lines of a log as a segment
  that continues from a head: the card's soak test uses it round by round,
  each round's head carried to the next and the last compared with the
  terminal's own (`crates/trusted-card/tests/soak.rs`). `signer-cli audit
  verify` always starts from the genesis tag. The terminal holds its head
  (`Terminal::audit_head`) and starts every chain there
  (`crates/trusted-core/src/lib.rs`).
- **Not a store.** The firmware's records go to a queue that is read off
  its console and then gone, and each boot starts a chain from zero
  ([architecture.md, §7](architecture.md#7-audit-and-clock); the firmware's
  README). The firmware's own code writes no flash today: its key is made at
  every boot, and it keeps nothing.
- **The host-side contract.** `signer-cli audit export` writes a log's head
  tag beside it, and `audit verify --expect-head` refuses a log whose chain
  verifies to another tag than the one named
  ([cli.md](cli.md#holding-a-log-to-its-head-tag)); that landed as PR #47,
  merge `196748d`. It finds a log cut short at its end, cut to nothing, or
  with its last record changed, **for an auditor who kept the tag out of
  band**. The `audit.head` beside an export is convenience, not that record:
  whatever can cut `audit.jsonl` can rewrite `audit.head`
  ([threat-model.md, §4](threat-model.md#4-explicit-gaps)).
- **The gap.** Nothing holds the head anywhere a rewrite of the host's log
  cannot reach. The device is the one party a host's file writes do not
  touch, and it forgets its head at every reset.

## 2. What the device side would add

1. **A home the host cannot write.** The head tag, persisted on the device
   after every record, in a flash sector no host instruction reaches. There
   is no APDU that writes flash today, and none would be added.
2. **One chain per device, across boots.** The first record a device writes
   after a reset would carry the persisted head as its `prev_tag`, not the
   genesis tag, so a log that omits a whole boot's records no longer
   verifies as a chain on its own. `verify_chain_from` already exists for
   the reader; `audit verify` would gain a way to be told the head a log
   starts from.
3. **A second place for the auditor's tag.** The device would say its head
   on its console and show it on its display; an auditor keeps it from
   there, and holds the host's log to it with `--expect-head`, unchanged.

What the auditor then has is a tag that the writer of the log cannot
produce: the host's copy. What the auditor does not have is a tag the host
cannot *substitute in conversation*: see §8.

## 3. The sector, and whose decision it is

**The map is the board support package's.** `firmware/stm32f469/memory.x`
declares the chip's whole flash as one region, `ORIGIN = 0x08000000, LENGTH
= 2M`, and says of itself that it is "the same as the board support
package's memory.x, on purpose", that the package's build script runs first
and "if the two ever disagree, this one is not what runs". The package at
`v0.3.0` (`2ff1f2a`) declares the same single region and reserves nothing.
So the reserved sector is a change to the package's `memory.x` first, filed
there and linked from here, as [AGENTS.md](../AGENTS.md) asks of a board
fact. **This page names no address for it.** It states what the chip offers
and what the choice has to satisfy.

**What the chip offers** (RM0386 Rev 6, Table 4): 2 MiB in two banks of
twelve sectors each; in each bank four sectors of 16 KiB, one of 64 KiB and
seven of 128 KiB. A 16 KiB sector erases in 250 to 500 ms at a parallelism
of x32, a 128 KiB sector in 1 to 2 s (DS11189 Rev 8, Table 50). The flash
endures 10 kcycles (Table 52).

**What the choice has to satisfy.**

- The linker never places code or data in it: the package's region shrinks
  or splits.
- It is outside every partition a bootloader would manage. In the
  `embassy-boot` probe's layout bank 1 is claimed from `0x08000000` to the
  end of the DFU partition (`0x08080000` + 384 KiB, which leaves sector 11
  spare), and "bank 2 has the same shape and is unused"
  ([the bootloader research, §5](research/2026-12-21-bootloaders-and-release-signing.md#5-embassy-boot-on-the-f469-probed)).
  That is a probe, not the decision on a bootloader; but a sector in bank 2
  is the one no candidate has claimed.
- The lane can reach it, or the lane is told it cannot. Renode's flash
  controller for this platform knows twelve sectors and no bank 2: asked to
  erase sector 12 it says "Tried to erase sector 12, which doesn't exist.
  Ignoring..." (run on 2026-12-30, §7). A sector of bank 2 therefore cannot
  be erased *through the controller* under Renode; a sector of bank 1 can.
- The firmware's images are 142 KiB with the panel and 122 KiB without
  (the firmware's README), so space is not the constraint; the two smallest
  sectors of bank 2 would cost 32 KiB of 2 MiB.

**A plain sector write, and nothing more.** The sector is erased and
programmed through the flash controller's ordinary unlock, the two keys
written to `FLASH_KEYR` (RM0386 §3.3.3). No write-protection bit is set, no
level of readout protection changes, and the development board stays at
level 0. That has a price, stated once: at level 0 a debugger reads the
sector and rewrites the head like anything else in flash. The home protects
the head against the **host**, which has no way to reach it, and against the
**reset**, which today forgets it. It does not protect it against a person
with the board and a debugger; that is what option bytes would be for, and
they are out of bounds
([the research, §3](research/2026-12-21-hsm-practice-and-option-bytes.md#3-standing-rules-for-development-boards)).
This would also be the first code in this firmware that erases or programs
the chip's flash, which makes it the first thing the independent review
reads.

## 4. The record: the head lives with the records

The vehicle is the keystore record format of
[#37](https://github.com/Amperstrand/signer/issues/37), not yet built: a
`FlashSurface` seam (read, program, erase) with an in-memory implementation
for tests and a file-backed one for the simulator; an append-only,
integrity-tagged record log with compaction; cursor-and-remaining parsing.
The head tag is one record kind in that log, beside the key records that
come later. Two properties of the surface decide the format:

- **Programming only clears bits.** "Successive write operations are
  possible without the need of an erase operation when changing bits from
  '1' to '0'. Writing '1' requires a flash memory erase operation" (RM0386
  §3.3.4). An erased sector reads `0xFF` everywhere, and a record is
  written into erased space exactly once.
- **A reset during an operation loses the guarantee.** "The contents of the
  flash memory are not guaranteed if a device reset occurs during a flash
  memory operation" (RM0386 §3.3.3). Data may not be programmed across a
  128-bit row boundary (§3.3.4).

**The record.** Sixty-four bytes, four 128-bit rows, programmed in order:

| bytes | field | content |
|---|---|---|
| 0–3 | magic and kind | the log's magic, and the kind: a keystore record or an audit head |
| 4–5 | length | of the body |
| 6–13 | epoch | a `u64` greater than that of every head record written before it |
| 14–21 | sequence | the audit `seq` of the last record the tag covers |
| 22–53 | head tag | the 32-byte chain tag |
| 54–57 | integrity | a CRC-32 over bytes 0–53 |
| 58–63 | not written | left erased |
| row 4 | commit | the same CRC-32, computed over rows 1–3 and programmed last |

A head record counts only when its commit row is programmed and its two
CRCs agree. Anything after the last complete record in a sector is ignored.
The CRC is the chip's own unit (RM0386, chapter 4) or a 32-bit truncation of
SHA-256, which the image already carries; either way the tag inside the
record is a SHA-256 output, and the CRC only tells a torn record from a
whole one.

**Two sectors, used in turn.** The head is appended to the active sector;
when the sector is full the next record goes to the other sector, and only
then is the first erased. One of the two always holds the newest complete
head. Erasing in place, after the last head was written, is what the
rejected version did (`Snapshot::persist` "erases and rewrites in place",
its own comment conceding that a torn checkpoint "leaves the previous…
none": [the review of the parallel session's work,
§3](research/2026-12-21-parallel-session-hsm-review.md#3-what-was-not-taken-and-why)).
That is not repeated.

**Torn writes**, against #37's acceptance ("power lost mid-program or
mid-erase leaves the previous record or the new one, never neither"):

| power lost | on the sectors | what the next boot reads |
|---|---|---|
| mid-program, before the commit row | the previous head complete, the new one partial | the previous head. The chain continues from it, and the host's log forks: its next line does not follow from the device's next record. A false refusal, seen as a fork |
| after the commit row | the new head complete | the new head |
| mid-erase of the older sector | the newer sector complete | the newest complete record, wherever it is |
| mid-erase, and the other sector does not parse | nothing complete | no head. The device starts a chain from the genesis tag and says so in its first record |

The fourth row is the one the manual leaves open ("not guaranteed",
§3.3.3): two sectors in different banks are the shape least likely to lose
both to one reset, and whether that holds is a board's to say, in an
owner-authorized window. The design's promise is narrower than "never
neither": a device that lost its head **says so**, in an audit record, so
that an auditor's kept tag refuses the gap instead of passing it.

**A budget.** Two 16 KiB sectors hold 512 head records between erases. A
signing session writes a handful of records (a login, a begin, a review, an
approval, a signature, a completion, a logout); a day of a hundred sessions
compacts the pair once or twice. At 10 kcycles that is years of such days,
and the number is arithmetic from the datasheet, not a measurement.

## 5. When the head is written, and how the chain continues

- **On every record.** The device's head then always equals the tag of its
  last record. Programming 64 bytes is sixteen words, 16 µs each in the
  typical case and at most 100 µs (DS11189 Rev 8, Table 50); the erase is
  the slow part, 250 to 500 ms, and happens once per 256 records per sector.
  Writing less often (at a logout, a cleanup, a timeout) leaves a window in
  which the host's log can be cut back to the last persisted head without
  the device knowing; the window is the choice, and "every record" is the
  default proposed here.
- **The bus stalls during a write.** "Code or data fetches cannot be
  performed while a write/erase operation is ongoing" (RM0386 §3.3.3),
  unless the operation runs in the bank the code is not running from
  (§3.3.5). A sector in bank 2 lets the console keep answering through an
  erase; a sector in bank 1 would stop the device for its duration. Under
  Renode there is no duration to see: `FLASH_SR` read `0x00000000` right
  after an erase (§7).
- **At boot.** The device reads both sectors, takes the complete head
  record with the greatest epoch, and its first record — today the key's,
  saying how the key was made — carries that head as its `prev_tag`. The
  chain is one per device from then on, not one per boot. The record says
  when it could not: no complete record, two records with one epoch, or an
  epoch that went backwards are each a reason to start from the genesis tag
  and to record why. That is a new kind of audit record, and the schema has
  no free-text field to say it in; a typed kind is the way
  ([architecture.md, §7](architecture.md#7-audit-and-clock)).
- **On the host.** A log is one chain's, and the simulator refuses a path
  that already holds records rather than append one chain to another's
  ([cli.md](cli.md#one-identity-across-commands)). The rule stays and gains
  a case: a host that starts a new file while the device continues an old
  chain must be refused by the host's own tool, because the file's first
  record would not say zero. The rejected version failed exactly here: its
  simulator "restored a chain head from that file while its audit file began
  anew, so the file's first record did not say zero"
  ([the review, §3](research/2026-12-21-parallel-session-hsm-review.md#3-what-was-not-taken-and-why)).

## 6. Reading the head out of band

Three ways, in the order in which a host could influence them:

- **The console.** The device says its persisted head the way it says its
  boot line, on request. The Renode lane already reads the records said over
  the console and checks that they form one chain with a second
  implementation of it ([emulation.md](emulation.md#tier-c-what-runs-under-renode));
  it would check from the persisted head instead of from zero.
- **An instruction.** A read-only APDU that returns the epoch, the sequence
  and the head tag, public like `TT_PUBKEY`: it changes nothing, signs
  nothing and needs no PIN ([apdu.md](apdu.md#ttpubkey--80-5b-p1-00)). It is
  a change to the contract that `apdu.md` owns, and to
  `crates/trusted-card/tests/card.rs`, which pins it.
- **The display.** The head tag shown on the device's own screen, all
  sixty-four hexadecimal digits, wrapped and paged by `trusted-display` and
  never clipped ([AGENTS.md](../AGENTS.md), Invariants). This is the one
  path that does not pass through the host at all, and the only one that
  is out of band in the sense [cli.md](cli.md#holding-a-log-to-its-head-tag)
  asks for: "somewhere a rewrite of the log cannot reach".

The simulator keeps its auditor-side head keeping: `audit export` and
`--evidence-dir` write `audit.head` as they do, and `--expect-head` reads it
or any other source. The file-backed `FlashSurface` of #37 gives the
simulator the same two sectors, so a "reboot" of the simulator on the same
surface continues the chain and the story shows it.

## 7. What Renode can and cannot show

Run on 2026-12-30 with Renode 1.16.1 on `platforms/cpus/stm32f4.repl`, the
file the board support package's platform includes, by the monitor's own
`sysbus` commands. Quoted from that run:

- **Fresh flash reads zero, not `0xFF`.** `0x080FF000` read `0x00000000`.
  A format whose sentinel is "all ones" sees the wrong thing on a fresh
  emulator.
- **A write lands without the controller and overwrites.** With no key
  written to `FLASH_KEYR` and no `PG` bit set, `0x080E0000` was written and
  read back; `0x080FF000` was written `0x12345678` and then `0xFFFFFFFF`,
  and read `0xFFFFFFFF`. The chip would keep `0x12345678`: programming
  only clears bits (RM0386 §3.3.4). **The emulator does not model
  program-only-clears.**
- **An erase needs the keys, fills `0xFF`, and spares its neighbour.**
  Without the keys: "Attempted to write 0x0001005A to a locked Control
  register. Ignoring...". With them, sector 11's first word went from
  `0x22222222` to `0xFFFFFFFF` while `0x080DFFFC`, in sector 10, kept
  `0x11111111`.
- **There is no busy period.** `FLASH_SR` read `0x00000000` immediately
  after. A power cut *during* an operation, the case §4 is about, cannot be
  produced by the model.
- **There is no bank 2.** "Tried to erase sector 12, which doesn't exist.
  Ignoring...".

So a Renode lane can show the contract — that the device continues its
chain across an emulator reset from a sector it can erase, and says its head
— only for a sector of bank 1. The record format, the commit rule and the
torn-write table are proven where the physics can be imitated: on the host,
with an in-memory `FlashSurface` that clears bits only and drops a write
where a test says to. Under Renode, as [emulation.md](emulation.md) says of
every lane: a pass at one tier is not a pass at the next.

## 8. What this does not prove

**A log rewritten whole with a new head still verifies, unless the auditor's
tag is kept out of band.** The chain is not a signature: anyone can compute
a chain from a first line, and a log rewritten from its first line verifies
against itself and against any tag taken from it. The device's home makes
the tag harder to take *from the log*; it does not make the log authentic.
And the auditor's copy is only as good as the conversation it came over: a
host that sits between the auditor's tool and the device can answer with
the forged log's head through the console or the instruction. The display,
read by a person, is the reading that no host intermediates.

Also not proven, and not claimed:

- That a torn write leaves what §4 says. No sector has been erased by this
  firmware; the table is a design, and #37's tests are where it would be
  shown, on an in-memory surface that imitates the physics.
- That a reset during an erase spares the other sector (RM0386 §3.3.3 does
  not promise it).
- Anything about the board. No hardware was used; a board needs an
  owner-authorized window ([labgrid.md](labgrid.md)).
- Anything against a debugger at level 0 (§3).

## 9. What must be decided

1. **Which sectors**, filed on the board support package first: two of the
   16 KiB sectors of bank 2, which no bootloader candidate has claimed and
   which Renode cannot erase, or a sector of bank 1, which it can.
2. **The write schedule**: after every record, as proposed, or at session
   boundaries with the window that leaves (§5).
3. **One chain per device across boots**, which changes what the console
   lane checks, what a host's file may hold, and what a reader needs to be
   told (`verify_chain_from`).
4. **How the head is read**: the console, an instruction, the display, or
   all three; and whether the display page is shown at boot or on request.
5. **The record kinds** that say the head was lost or restored, and with
   them the first change to the audit schema since the key's record.
6. **The integrity value**: the CRC unit or a truncated SHA-256.
7. **The review**: the first flash-writing code in this firmware, read
   before it is merged, as the roadmap reserves.

## Sources

Read on 2026-12-30 unless dated otherwise.

- This repository: `crates/trusted-core/src/audit.rs` and `lib.rs`;
  `firmware/stm32f469/memory.x`; `firmware/README.md`;
  `docs/architecture.md` §7; `docs/cli.md`; `docs/threat-model.md` §4;
  `docs/emulation.md`; `docs/roadmap.md`; the research of 2026-12-21 (the
  parallel session's review §3; the bootloaders §5; the option bytes §3);
  `docs/handover/2026-12-30-opencode-handover.md` (P2, the audit chain's
  head needs a home). PR #47's merge, `196748d`, read from `git log`.
- RM0386, *STM32F469xx and STM32F479xx advanced Arm-based 32-bit MCUs*,
  Rev 6 (May 2024), DM00127514: Table 4 (flash organization), §3.3.3
  (erase and program), §3.3.4 (programming), §3.3.5 (read-while-write),
  chapter 4 (CRC calculation unit):
  <https://www.st.com/resource/en/reference_manual/rm0386-stm32f469xx-and-stm32f479xx-advanced-armbased-32bit-mcus-stmicroelectronics.pdf>
- DS11189 Rev 8 (November 2023), *STM32F469xx* datasheet: Table 50 (flash
  programming times), Table 52 (endurance and data retention):
  <https://www.st.com/resource/en/datasheet/stm32f469ni.pdf>
- `Amperstrand/embassy-stm32f469i-disco` at `v0.3.0` (`2ff1f2a`): `memory.x`,
  `renode/README.md` and `renode/stm32f469i-disco.repl`, read from the local
  cargo checkout.
- Renode 1.16.1 (`d66b0c2a-202602160923`), `platforms/cpus/stm32f4.repl`
  from the local install; the monitor run quoted in §7. The RTC and flash
  controller models were read at `master` of `renode/renode-infrastructure`
  (`STM32F4_FlashController.cs`: a table of twelve sectors) for §3's
  "twelve sectors"; the run itself showed the same.
