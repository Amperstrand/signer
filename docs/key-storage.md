# Hardware-backed key storage (design note)

Status: **not implemented**. The demo uses `SoftwareBackend`, whose private
key is extractable by construction. A production signer must replace it.
The `SignBackend` contract is the seam: keep it unchanged and make the key
non-extractable behind one of the options below.

## Option A — STM32F469 flash + RDP/PCROP

- Store the CA/release private key in a dedicated flash sector.
- Enable RDP level 2 (debug port disabled) and PCROP on the key sector.
- Add a secure bootloader that verifies the application image before
  jumping; otherwise an attacker can replace the firmware and ask it to sign.
- Derive/attest the key at provisioning; never export it.
- Provide a `SignBackend` that performs P-256 with a software implementation
  but reads the scalar only inside the protected region.

What this protects against on this chip, and what it does not (a debugger
can still read SRAM under level 1; the level can be glitched down; level 2
is permanent): [the research of 2026-12-21](research/2026-12-21-hsm-practice-and-option-bytes.md#2-the-chips-option-bytes-what-is-dangerous-and-what-is-not).

**Pros:** no extra hardware; same board. **Cons:** the STM32F4 has no
hardware ECC engine for P-256 signing in this crate; the scalar still exists
in memory while signing, and RDP/PCROP must be reviewed against the exact
revision. A compromised application can still ask the key to sign; the
trusted UI and policy are the remaining control.

## Option B — JavaCard applet

- Use a JCOP3 J3R180/J3R200 card with IsoApplet (GPL-3.0) or a reviewed
  applet.
- The card generates the P-256 key; the host/terminal sends a digest and
  receives a signature. The scalar never leaves the card.
- Implement `SignBackend` over ISO 7816 (the `ccid-firmware-rs` smartcard
  transport is a reference).
- PIN and try-counter live on the card; secure messaging is still needed on
  the wire.

**Pros:** strongest practical non-extractability for this project; card can
be removed. **Cons:** extra hardware, applet licensing (IsoApplet GPL-3.0
vs this project's GPL-2.0-or-later is compatible only via GPLv3), and card
lifecycle/provisioning.

## Option C — external secure element

- ATECC608/SE050 or similar with a reviewed Rust driver.
- Key slots and policy are configured at provisioning; signing happens
  inside the element.
- Requires a board revision or a shield; verify the exact part's curve and
  authentication guarantees.

## What "hardware-backed" must mean here

1. The private key never appears in host RAM, logs, or a debug interface.
2. The signing operation is only reachable through the terminal's
   authorization state machine and local approval.
3. The boot chain verifies the application image; otherwise the key is only
   as trustworthy as the flash contents.
4. The key cannot be exported through any documented or debug interface.
5. The claim is independently reviewed against the exact silicon revision
   and configuration. Do not infer it from "the key is in flash."

## PKCS#11 surface

`trusted-pkcs11` exposes the simulator CA key through a read-only PKCS#11
2.40 module. It is the compatibility surface for OpenSC `pkcs11-tool` and
OpenSSL's PKCS#11 provider, including `openssl ca`. It is not
hardware-backed and auto-approves in the simulator; see
[pkcs11.md](pkcs11.md).

## Current status

- `SoftwareBackend`: real P-256, extractable, demo only.
- `VirtualCardBackend`: in-process simulation of non-extractability, still
  shares the host process.
- No RDP/PCROP, JavaCard, or secure-element backend exists yet.

## Satochip + Nostr (specific path)

Satochip v0.14-0.2+ supports BIP340 Schnorr for Nostr without key tweaking:

- `INS 0x7C` (`TaprootTweakPrivateKey`), P1 key number or `0xFF`, P2 `0x01`
  (`TAPROOT_BYPASS_TWEAK`) stages the untweaked key; `feature_nostr_policy`
  must be enabled.
- `INS 0x7B` (`SignSchnorrHash`), P1 `0x00`, data = 32-byte hash returns the
  64-byte signature; `feature_schnorr_policy` must be enabled.
- The x-only Nostr pubkey is the x coordinate of the staged public key (or
  `get_extended_key(path, for_signing=true)`).
- `specte-rs`'s `rust/satochip` (local branch `pr-gate-474`) has the secure
  channel, PIN, BIP32, and ECDSA `sign_hash`, but not these two commands. Adding them is the missing
  adapter; a swapped card must be refused via the pinned authentikey before
  the PIN is sent.

This path is optional: the Nostr application and `SignBackend` seam are
already in place. `trusted-satochip` has the APDU command layer and a
`SatochipNostrBackend` adapter over a `SatochipNostrCard` trait; the real
secure-channel client is the remaining adapter. See
[satochip-nostr.md](satochip-nostr.md) for the exact client changes and test
plan.

## Decision: milestone 2 (design note)

Status: **design note**. This section describes what *would be*, option by
option, and what it would cost; the decision is the owner's and is not made
here. It is the decision memo that
[#36](https://github.com/Amperstrand/signer/issues/36) asks for, to be
settled as item D-88 on the DECISIONS issue of Amperstrand/amperstrand-ops
(#291). The chip facts are those of [the research of 2026-12-21](research/2026-12-21-hsm-practice-and-option-bytes.md)
and of RM0386, cited where they are used and not derived again. Each option
is read against the milestone's acceptance
([roadmap.md, §2](roadmap.md#2-hardware-backed-key-storage--next)): key
material never appears in host memory or logs; a host compromise cannot
export the CA key; the storage path is independently reviewed.

### What is being chosen, and what is not

- **Where the private key's scalar lives, and which chip runs the scalar
  multiplication:** in the F469's own flash (A), on a smart card the device
  talks to over ISO 7816 (B), or in a secure element on the board's I²C bus
  (C). In every option the `SignBackend` contract stays as it is
  ([architecture.md, §6](architecture.md#6-backend-contract)), the key is
  made on the key holder and never exported, and approval stays on the
  device's display.
- **Not chosen here:** readout protection (every development board stays at
  level 0, and no script in this tree programs option bytes:
  [the research, §3](research/2026-12-21-hsm-practice-and-option-bytes.md#3-standing-rules-for-development-boards));
  the bootloader ([the research on
  bootloaders](research/2026-12-21-bootloaders-and-release-signing.md)); the
  PIN's deployment shape
  ([roadmap.md, §3](roadmap.md#3-firmware--runs-under-renode-the-board-is-next));
  and key lifecycle, ceremony and attestation, which all presuppose this
  decision.
- **Four adversaries are asked of each option,** as the issue names them: a
  compromised **host**, **board theft**, **glitch equipment** (a supply dip
  or an electromagnetic pulse, with the skill to use it), and the **supply
  chain** (a part, a vendor's firmware, an applet or a driver that is not
  what it says).

### Option A — STM32 flash under readout protection

**What it is.** The key is generated on the F469 and stored in a flash sector
that readout protection covers; the firmware signs with a software P-256
over the scalar read from that sector.

**What it protects against.** Board theft, once the option bytes are
programmed: under level 1 the debug port gets a bus error on any read of the
flash, and regressing the level to 0 mass-erases the user flash first
(RM0386 Rev 6 §3.4.3; [the research, §2.1](research/2026-12-21-hsm-practice-and-option-bytes.md#21-readout-protection-what-each-level-does)).
Host compromise: the key is not on the host in any option, so the acceptance
holds for A as for B and C. What it does not cover is a replaced firmware,
which gets the *use* of the key; firmware is replaced by a debugger on the
board or by an update path, and none is built today, which is why Option A
asks for a verifying bootloader above. Glitch equipment: not protected. The
level can be glitched down
([the research, §2.2](research/2026-12-21-hsm-practice-and-option-bytes.md#22-what-level-1-does-not-protect-on-this-family)).
Supply chain: the scalar is protected by ST's silicon and by first-party
code only. ST's Secure Engine cannot be taken (SLA0048:
[the research, §2.4](research/2026-12-21-hsm-practice-and-option-bytes.md#24-sts-secure-boot-package-and-its-licence)),
so the bootloader that guards the key is code this project writes and
reviews.

**What it cannot do, on this chip.**

- The scalar exists in SRAM while the firmware signs, and under level 1
  SRAM stays readable through the debug port
  ([the research, §2.2](research/2026-12-21-hsm-practice-and-option-bytes.md#22-what-level-1-does-not-protect-on-this-family)).
- PCROP does not close that. A PCROP sector "can only be accessed for code
  fetch through ICODE Bus"; every read through the D-bus raises `RDERR`
  (RM0386 §3.4.5). It protects a program, not a datum, and a scalar is read
  as data to sign with it.
- The OTP area is no home for it either: 16 blocks of 32 bytes that "cannot
  be erased", each programmable until its lock byte is written (RM0386
  §3.5). A key burned there could never be rotated, and is readable at
  level 0, where every development board stays.
- Level 2 is irreversible ("the level of protection cannot be decreased",
  RM0386 §3.4.3), and the owner's rule is that it is never flashed
  ([the handover, §2.1](handover/2026-12-30-opencode-handover.md#21-the-board-this-is-the-owners-standing-instruction)).
- There is no hardware to help. Table 2 of the STM32F469xx datasheet
  (DS11189 Rev 8), which lists the part's peripherals, names no cryptographic
  processor; RM0386's CRYP chapter, whose AES core counts GCM among its
  modes, describes a block that table does not list for this part. (RM0386
  §1.4 sends the reader to the datasheet for availability; the datasheet was
  read for that table, not beyond it.)

**What it costs.** Parts: none. Wire: none. Code to write and review: a
verifying bootloader, of which none exists (`embassy-boot` was probed for its
swap, its signature verification was "not exercised by the probe", and it
has "no anti-rollback counter":
[the bootloader research, §5](research/2026-12-21-bootloaders-and-release-signing.md#5-embassy-boot-on-the-f469-probed));
a key sector taken out of the flash map, which is the board support
package's `memory.x` to change, since it declares the whole 2 MiB as one
region and the linker finds its file first (`firmware/stm32f469/memory.x`);
a key-generation and provisioning path on the device, with PIN entry on the
device, neither built; and the independent review of all of it. What a
person must do: decide to program option bytes on a production unit, on an
expendable board first, rehearsing the way back, and accept that level 2
ends debugging on that unit
([the research, §3](research/2026-12-21-hsm-practice-and-option-bytes.md#3-standing-rules-for-development-boards)).

**The arithmetic.** On the one board this project has, at level 0, Option A
stores the key where a debugger reads it: it is the software key of today
plus a flash write. Its protection begins only when option bytes change, and
that is the one step the owner has ruled out for development. So the
milestone's acceptance can be *shown* for A only on a unit spent for it, and
until then A's evidence tier is the software key's: host and Renode. The
research already weighed this
([§2.2](research/2026-12-21-hsm-practice-and-option-bytes.md#22-what-level-1-does-not-protect-on-this-family))
and suggested, were A kept, keys that are per device, so that one extracted
key is one device's loss.

### Option B — a JavaCard applet behind a reader on the device

**What it is.** The key is generated inside a smart card's applet; a
`SignBackend` on the device sends it a 32-byte digest over ISO 7816 and gets
a signature back. The card's PIN and try counter are the card's own.

**Where the reader hangs decides the option.** The card must hang off the
device, never off the host. A card in the host's reader is a card the host
can talk to: a compromised host that has seen the PIN on the wire, because
it relays it, verifies it and signs what it likes, and the approval on the
display becomes advisory. The backend contract cannot tell the two
topologies apart; the wire can. Today `trusted-satochip` is a **host** crate
([architecture.md, §2](architecture.md#2-crates)) and the firmware has no
card transport at all, so the device-side transport is the part to build.

**What it protects against.** Host compromise: yes, with the topology above,
because the host never sees the card's APDUs. Board theft: the key leaves
with the card, and the card's own PIN and try counter gate its use after
theft. That is the one gate, among the three options, that lives inside the
key holder and not in the device's firmware. How far the card's silicon
resists physical attack is the card vendor's claim, and none was read here
(**unverified**: NXP's JCOP3 certification documents were not read). Glitch
equipment: a smart card is built against that class, which is why the
research weighs toward B or C
([§2.2](research/2026-12-21-hsm-practice-and-option-bytes.md#22-what-level-1-does-not-protect-on-this-family));
the claim is the vendor's. Supply chain: the applet is open source and
reviewable. IsoApplet (GPL-3.0) carries P-256; Satochip (AGPL-3.0) carries
secp256k1 only ([prior-art.md, §3](prior-art.md#3-javacard-applets-for-non-extractable-p-256-on-j3r180j3r200)).
The card's operating system is the vendor's. A swapped or counterfeit card
must be refused before the PIN is sent, by pinning the authentikey
([satochip-nostr.md](satochip-nostr.md#specte-rs-client-changes)), and the
applet's versions have hazards of their own
([satochip-nostr.md](satochip-nostr.md#version-hazards)).

**What it costs.** Parts: a card (the Satochip card is "the card already
provisioned here", by the prior-art survey; a J3R180 or J3R200 for
IsoApplet) and a reader for the device. Wire: the F469's USART has a
smartcard mode for the ISO 7816-3 asynchronous protocol (RM0386 §30.4.11:
the `SCEN` bit, 8 bits plus parity, 1.5 stop bits, an open-drain half-duplex
line, and an optional clock on the USART's clock pin), so the reader is a
socket, a reset line, a supply switch and those two pins. None of that is on
the kit: UM1932 Rev 5, the kit's user manual, names no card socket in its
text (searched for "smart card", "SIM" and "card slot" on 2026-12-30). A
USB CCID host stack is the alternative, and the firmware has none
(**unverified**: whether `embassy-stm32` 0.6 offers one was not looked up).
Code to write and review: a card transport in the firmware (T=0 or T=1 over
that USART); a `no_std` P-256 card backend, of which none exists —
`trusted-satochip` holds the Nostr APDU layer and an adapter over a
`SatochipNostrCard` trait with a mock (145 lines of APDU layer and 232 of
adapter, counted on 2026-12-30), and the P-256 CA key needs IsoApplet, for
which nothing is written; the secure-channel client the card requires (the
client in `specte-rs` has the channel and the PIN and lacks two Nostr
commands, and a second MIT client does not verify the authentikey signature:
[satochip-nostr.md](satochip-nostr.md#local-client-sources)); and the
mapping of the card's PIN format and try counter onto `verify_pin`,
`auth_state` and `deauthenticate`. What a person must do: load and
personalize a card in an owner-authorized window
([satochip-nostr.md](satochip-nostr.md#labgrid): "Do not personalize or
reset a card without an owner-authorized window"); wire the reader to the
board; enter a PIN on the device, which is not built.

**What it cannot do.** Carry the CA key (P-256) and the Nostr key
(secp256k1) in one applet, by the prior-art survey: it takes two applets or
two cards. Review content: the card signs a digest it has not seen, so
content awareness stays on the device, as the model intends. Prove its real
topology without hardware: in the simulator the "device" is a process on
the host and the reader is the host's, so the simulator proves the APDU
contract and nothing about where the wire goes; only the firmware shape can.
Say anything about the card's silicon from this repository: that is a vendor
document this project has not read.

**The arithmetic.** B is the project's original goal and the option the tree
already leans on: an APDU layer, a mock card, a virtual card place on the
bench (`vcard-satochip`, [satochip-nostr.md](satochip-nostr.md#labgrid)), and
the handover's P2 names it first
([§3](handover/2026-12-30-opencode-handover.md#3-the-work-list-in-priority-order)).
It is also the option with the most hardware to add, the reader, and the
only one whose gate against use after theft lives inside the key holder. It
needs no option byte, and its software lane runs whole against a virtual
card with no board at all.

### Option C — an external secure element on the board's bus

**What it is.** The key is generated inside a second chip on the board, an
ATECC608B (Microchip) or an SE050 (NXP), which signs a digest it is handed
over I²C.

**Facts read for this option** on 2026-12-30, as a search engine returned the
documents' text; the PDFs were not downloaded, because the direct addresses
refused the fetch. ATECC608B device summary data sheet DS40002239A:
"Protected storage for up to 16 keys, certificates or data"; ECDSA (FIPS
186-3) and ECDH ("FIPS SP800-56A") on NIST P-256; AES-128 with a Galois
field multiply for GCM; "Two High-Endurance Monotonic Counters"; a 72-bit
unique serial number; I²C at 1 MHz or a single-wire interface; memory access
that "can be restricted in a variety of ways and then the configuration can
be locked". SE050 product data sheet Rev. 3.8 (18 October 2023): "CC EAL 6+
certified HW and OS"; a FIPS 140-2 certified platform, for "a specific
product type"; JavaCard 3.0.5; GlobalPlatform 2.3.1; ECDSA, ECDH, ECDHE and
EdDSA on NIST curves of 192 to 521 bits; AES-128, 192 and 256 with GCM;
"Secured user flash memory up to 50 kB"; SCP03 to bind the element to its
host; I²C up to 3.4 Mbit/s; a 3 × 3 mm package. Rust drivers on crates.io:
`at-cryptoauth` 0.6.0 (MIT OR Apache-2.0; `no_std`; `embedded-hal` 1.0; "Only
the ATECC608A is supported", other devices "not tested"),
`Rusty_CryptoAuthLib` 1.0.0 (Apache-2.0 OR MIT; ported from Microchip's C
library; "a product of my interest in 'learning the language'", by its own
README), and `se05x` 0.4.2 (Nitrokey; LGPL-3.0-only; `no_std`; T=1 over I²C
as UM11225 describes; `embedded-hal` 1.0 since its 0.2.0). None of the three
has been reviewed by this project: the review is a cost line, not a given.

**What it protects against.** Host compromise: yes, by the same argument as
B, because the element is on the device's bus and not the host's. Board
theft: the key does not leave in a readable form, by the element's design.
But the element has no display and no PIN pad, so *use* after theft is gated
by the device's firmware unless the element is configured to demand a secret
per command (an I/O-protection key on the ATECC; a user-ID session on the
SE050). **Unverified:** whether either of those carries a try counter, in
what was read. Glitch equipment: the SE050's data sheet claims "Effective
protection against advanced attacks, including Power Analysis and Fault
Attacks" under its certification; the ATECC608B's summary sheet names no
evaluation level in what was read (**unverified**). Supply chain: the
element's firmware is the vendor's, certified for the SE050 and unverified
for the ATECC; a third-party driver is to be reviewed; and counterfeit parts
are to be refused. NXP says it provisions attestation keys in "all the
generic SE050 variants" (its SE050E user guidelines, as returned; the
document number was not seen), which a client can pin; for the ATECC the
72-bit serial and a certificate in slot 0 are the handle.

**What it costs.** Parts: the element, on a breakout or a shield. Wire: two
I²C lines and power; the kit has an I²C extension connector, CN11 (UM1932
Rev 5, §4.16), so it asks for no board revision. Code to write and review: a
`no_std` `SignBackend` over one of the drivers; provisioning, in which the
key is generated inside the element and the configuration is locked
afterwards; and the driver review. For `se05x` there is a licence question
as well: LGPL-3.0-only is compatible with this tree's GPL-2.0-or-later only
through its "or later" clause, and §4(d) of the LGPL asks a combined work
either to ship the application code in a form that lets a user relink it
with a modified library (§4(d)(0)) or to link through a shared library
(§4(d)(1)). As read on gnu.org on 2026-12-30, not as advised: a public
source tree meets the first, a sealed image would not. What a person must
do: connect the element, personalize it in an owner-authorized window, and
keep the vendor's certificate or the pinned identity.

**What it cannot do.** Keep its bus confidential by itself: between the MCU
and the element the digests and signatures travel in the clear on I²C unless
SCP03 is run (SE050) with keys that then live in the MCU's flash, readable at
level 0. Gate use after theft as a card does, in what was read. Make the
device a whole tamper-resistant thing: the MCU stays an F469 at level 0
whose firmware a debugger can replace, and a replaced firmware can ask the
element to sign exactly as the reviewed one does. Do without a driver review,
or without the licence question above.

**The arithmetic.** C costs the least hardware of the three, two wires and a
part, and carries the strongest silicon claim on paper, for the SE050. Its
weakness is A's at the far end: whoever runs the MCU signs.

### The options side by side

| | A: flash under RDP | B: JavaCard | C: secure element |
|---|---|---|---|
| A host compromise cannot export the key | yes: the key is not on the host | yes, if the reader is on the device | yes |
| A host compromise cannot *use* the key | only with a verifying bootloader | yes: the card is not reachable from the host | yes: the element is not reachable from the host |
| Board theft: the key | readable at level 0; not at level 1 or 2 | the card vendor's claim (unverified here) | the vendor's claim (SE050: CC EAL 6+) |
| Board theft: the use | the device's firmware is the gate | the card's PIN and try counter are the gate | the element's policy, else the firmware (unverified) |
| Glitch equipment | not protected (the research, §2.2) | the card vendor's claim | the vendor's claim |
| Supply chain | ST's silicon; a first-party bootloader | the card's OS; an open applet; the authentikey | the element; a third-party driver; attestation |
| Parts | none | a card, a reader | the element, two wires |
| Option bytes | **yes**: the protection begins with them | no | no |
| Code to write | a bootloader; a key sector; provisioning | a transport; a P-256 backend; the channel client | a backend over a driver; provisioning |
| Provable without hardware | the logic only (host, Renode) | the APDU contract, against a virtual card | the logic only |
| The development board | spent for the evidence | untouched | untouched |

### Recommended default

**Option B, a JavaCard applet behind a reader on the device, with Option C
held as the fallback.** The reasons, in the order they weigh: it needs no
option byte, so its evidence costs no board; the gate against use after
theft is inside the key holder; the tree already leans on it (an APDU layer,
a mock, a virtual card place, and the handover's P2 naming it first); and
its software lane runs against a virtual card with no hardware window at
all. Two facts would turn the default to C: if the device-side reader proves
too costly to build and review (a socket and the USART's smartcard mode are
simple, and the USB alternative is unbuilt), or if the owner prefers a
soldered part with a certification claim to a removable card whose claim
this project has not read. Option A is not recommended: on the development
board it is the software key plus a flash write, and off it the research's
facts (SRAM readable under level 1, the level glitchable, level 2 permanent)
price it above what it gives.

**The decision is the owner's.** It goes to the DECISIONS issue
(Amperstrand/amperstrand-ops #291, item D-88) as one numbered comment: what
it blocks, the options, this recommended default, and the registry issue.
This memo is its input, not its outcome. Until a storage path is implemented
and independently reviewed, the device is not described as hardware-backed.

### What this does not prove

- That any option works. None is built: no card transport, no P-256 card
  backend, no element backend, no bootloader and no flash map exists in the
  tree.
- Anything about the board. No hardware was used, and
  [labgrid.md](labgrid.md) governs as before. The host and Renode tiers
  that would test the software lane say nothing about a reader, an element or
  the silicon.
- The vendors' claims. The cards' and the elements' resistance to physical
  attack is quoted from their documents or marked unverified, and no
  certification was read in full.
- That the USART's smartcard mode works on this board. It is read from
  RM0386, not tried.

### What must be decided

1. The option itself (D-88), with the fallback named.
1. For B: where the reader hangs (the device, by this memo, to be confirmed),
   and which applet carries the P-256 CA key when Satochip carries only
   secp256k1.
1. For C: the part (ATECC608B or SE050), and whether an LGPL-3.0-only driver
   is acceptable in the image.
1. For A, if the owner keeps it: which unit is spent, and whether keys are
   per device.
1. The order of work after the decision: this memo, then the keystore record
   format ([#37](https://github.com/Amperstrand/signer/issues/37)), then the
   backend.
