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
