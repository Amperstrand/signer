# The signer's documentation

Start with the [README](../README.md) for what the project is and why, then
pick by what you need.

## I want to see it work

- **[Walkthroughs](stories/README.md)**: eight user stories as they ran, with
  the commands, what the device showed, and every check. Begin with
  [Review before signing](stories/review-before-signing.md), which has
  pictures of the display.

## I want to understand it

- **[Threat model](threat-model.md)**: what is protected, from whom, and what
  is explicitly not claimed.
- **[Architecture](architecture.md)**: the parts, their contracts, and the
  signing session from begin to commit.
- **[The card protocol](apdu.md)**: the APDUs a host sends, their status
  words, and the rules behind them.
- **[Keys and mechanisms](key-roles.md)**: every way a signature can be
  asked for, which key and mechanism each one reaches, what refuses it,
  and where its approval is bound.
- **[Verification](verification.md)**: what is proven, by which test, and what
  the tests cannot prove.
- **[Emulation and test tiers](emulation.md)**: how host tests, the simulator,
  Renode and the bench relate.

## I want to use it

- **[The command line](cli.md)**: `digest`, `nostr`, `ca`, `keys`, `status`,
  and keeping evidence.
- **[PKCS#11 and HSM tooling](pkcs11.md)**: using the CA key with `pkcs11-tool`
  and OpenSSL, how the Thales-Luna vocabulary maps onto standard tools, and
  the differences you will notice.
- **[Nostr](nostr.md)**: what the device signs, the policy, and the optional
  Satochip key.
- **[Firmware signing](firmware-signing.md)**: the release manifest and the
  bootloader half that is still to be built.
- **[Interoperability](interoperability.md)**: where hashing happens with
  standard middleware, and what that means for content awareness.

## I want to judge it

- **[Comparison](comparison.md)**: HSMs, hardware wallets, CA software and
  software signers on four questions, with sources.
- **[Real-world uses](use-cases.md)**: who would use this, how, what it stops
  and what is missing.
- **[Security status](../SECURITY.md)** and
  **[verification](verification.md)**.
- **[Prior art](prior-art.md)**, the
  **[2026-12-19 research notes](research/2026-12-19-signer-prior-art.md)**,
  the **[review of a parallel session's work](research/2026-12-20-parallel-session-review.md)**
  the **[USB CCID transport decision](research/2026-12-20-usb-ccid-transport.md)**,
  the **[review of a second parallel session's work](research/2026-12-21-parallel-session-hsm-review.md)**
  **[what this chip's option bytes really do, and where the signer stands against HSM practice](research/2026-12-21-hsm-practice-and-option-bytes.md)**
  and **[bootloaders and release signing: Specter's, MCUboot, embassy-boot, and a scheme for every Amperstrand firmware](research/2026-12-21-bootloaders-and-release-signing.md)):
  what was studied, what was chosen and why, with licences.

## I want to build on it

- **[Development guide](development.md)**: building, the test gate, the user
  stories, and how to write one.
- **[Roadmap](roadmap.md)**: the order of work and the reasons.
- **[Key storage](key-storage.md)**: the options for keys in hardware on the
  STM32F469, and the decision memo for milestone 2: what each option would
  protect and cost, with a recommended default that is the owner's to take.
- **[The audit head's home](audit-storage.md)**: a design note for where the
  device would keep the head tag of its audit chain, in a reserved flash
  sector, on the keystore record format.
  STM32F469.
- **[Anti-rollback](anti-rollback.md)**: a design note for a monotonic
  counter for release signatures that outlives a power cycle: the chip's
  backup registers, the keystore record, a secure element's counter, and
  what each survives.
- **[Secure messaging](secure-messaging.md)**: a design note for
  confidential commands and responses on the card surface: ECDH-ephemeral
  keys bound to the channel's session id, AES-GCM both ways, and a device
  policy that refuses plaintext.
- **[The firmware](../firmware/README.md)**: what runs on the STM32F469,
  its console, the two images, the Renode lanes, and the bring-up order for
  a board.
- **[Board bring-up](board-bringup.md)** and **[Labgrid](labgrid.md)**: the
  state of the hardware work and the read-only bench tools.
- **[NIP-46 bridge](nip46.md)**, **[OpenPGP](openpgp.md)**,
  **[Satochip](satochip-nostr.md)**: designs for what comes next.
- **[Provenance](provenance.md)** and **[the original reports](history/)**:
  where the code came from and what was fixed since.
- **[Handovers](handover/)**: what one agent handed the next, dated, with
  the work list of each as issues.

## Reading the status lines

Every design page opens with a status: **implemented**, **host application
implemented**, **design note**, or **not implemented**. Those words are
chosen deliberately. "Implemented" means the gate exercises it; "design note"
means nothing in the gate depends on it. The one rule for all of these pages
is that they describe what is; plans live in the roadmap.
