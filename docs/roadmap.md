# Roadmap

The project is a trusted signer, not just a CA. The milestones below keep
the authorization model fixed and add interpreters, curves, and hardware.

## 0. Host prototype — done

- `no_std` core, CA application, digest application, firmware-manifest
  application, software/virtual/mock backends, simulator, OpenSSL-verified
  demo.
- 128 Rust tests, 29 user stories that run the real tools, and the
  end-to-end demonstration.
- STM32F469 target check for the no_std crates.

## 1. HSM compatibility — host-side done

`trusted-pkcs11` is a read-only PKCS#11 2.40 module for the simulator's
P-256 CA key, built on `native-pkcs11`. OpenSC `pkcs11-tool` lists it and
signs; OpenSSL's PKCS#11 provider loads the key, signs, and runs `openssl
ca` against it; `cargo test -p trusted-pkcs11` covers the login rules
through the `cryptoki` client, and the
[HSM-tooling story](stories/use-standard-hsm-tooling.md) runs it all in CI
and renders the walkthrough. This is the poor-man's-HSM surface for
learning/testing. The module is fork-safe: a forked child forgets what it
inherited, answers `CKR_CRYPTOKI_NOT_INITIALIZED` until its own
`C_Initialize`, and can no longer stop its parent's simulator;
`pkcs11-tool --test-fork` runs in the HSM-tooling story. `pkcs11-tool
--test` cannot test this token (its signature test is RSA-only, and it
wants a read/write session), so the clients' own suites are the coverage.
Next: offer the two small gaps upstream to `native-pkcs11` rather than
carry more replacements ([pkcs11.md](pkcs11.md) lists what remains).

## 2. Hardware-backed key storage — next

The current demo CA key is software and extractable. The first hardware
milestone must make the private key non-extractable:

- Option A: STM32F469 flash key behind RDP level 2 / PCROP, with a secure
  bootloader and attestation of the application image.
- Option B: JavaCard applet (IsoApplet is the leading P-256 candidate) over
  ISO 7816, with the `SignBackend` implementation talking APDUs.
- Option C: an external secure element with a documented, reviewed Rust
  driver.

What readout protection buys on this chip is read from ST's documents in
[the research of 2026-12-21](research/2026-12-21-hsm-practice-and-option-bytes.md#22-what-level-1-does-not-protect-on-this-family),
and it is less than Option A assumes: under level 1 a debugger can still
read SRAM, where the scalar is while it signs; the level can be glitched
down with equipment that is not secret; and level 2, which ST calls
mandatory for immutable code, is permanent. That weighs toward B or C, or
toward keys that are per device, and it is the owner's to decide. It does
not change the order.

Acceptance: key material never appears in host memory or logs; a host
compromise cannot export the CA key; independent review of the storage
path. Until then, do not describe the device as hardware-backed. The
options and their trade-offs are in [key-storage.md](key-storage.md).

## 3. Firmware — runs under Renode; the board is next

- `firmware/stm32f469` is the signer: the card behind a serial console, its
  display on the panel, approval on the touch controller. Its console
  protocol is tested on the host, and the signer image passes 52 checks
  under Renode (`scripts/renode-firmware.sh`), where it makes a key,
  answers the card protocol, approves on a tap and signs a digest, a
  certificate and a manifest.
- **Run it on the board.** First done 2026-12-20: flashed, booted, its
  boot line said the touch controller answered, and the session's 27
  finger-free checks passed with nobody at the board. Done again
  2026-12-21 in `--touch none`: 34 checks passed, and the panel showed
  every page the session put up, photographed
  ([verification.md](verification.md#what-the-board-proves)). What remains
  of this step: a person's taps approving on the panel, and eyes on what
  the panel shows. The bring-up order is
  in `firmware/README.md`, and the session to run is the one the Renode
  lane runs, over the ST-Link's serial port with the taps made by a person
  (`tests/hardware/renode/console.py --no-renode --port ...`). Both need an
  owner-authorized hardware window.
- **Settle the receive question.** Under Renode, what arrives while the
  device is transmitting is lost even with its characters 60 ms apart, and
  arrives whole when the device is idle. That points at the emulator's
  model rather than at the firmware; whether a board does the same is the
  first thing to try there.
- **Decide what carries the USB transport.** `ccid-firmware-rs` has CCID,
  pcscd recognition and a Renode USB/IP lane, on `stm32f4xx-hal`; this
  firmware is on embassy, on the board support package specte-rs runs on,
  and the two HALs cannot share the chip. **Decided on the facts of
  2026-12-20**
  ([research](research/2026-12-20-usb-ccid-transport.md))**: the CCID
  device class is in `embassy-usb` 0.7.0 itself (MIT OR Apache-2.0), not
  in the 0.6.0 the board stack pins — so the board support package moves
  to 0.7.0 first, the Renode USB/IP lane proves the class against pcscd
  with no board, and the firmware gains its third shape: the card behind
  the CCID class. `usbd-ccid` speaks `usb-device`, which embassy-usb does
  not; moving behind the CCID firmware puts two HALs on one chip.
- **The panel and the touch controller** are wired to `trusted-display`,
  which is tested on the host and draws the simulator's pictures. What is
  untested is the board's part: the frame buffer, the display controller,
  the touch samples.
- **A wall clock** from the RTC, **a PIN set on the device** (today it is
  fixed when the image is built), and a hardware-backed key. The serial
  source already is the hardware RNG.
- **The PIN: development and deployment.** The owner's rule of 2026-12-20:
  for all development the PIN is `1234`, on every project — one value,
  nobody carries a made-for-the-run number to the board; the gate still
  builds its own images with a PIN made for the run, because that is what
  proves the knob. Deployment is the other shape, and it is a roadmap item
  because it moves the PIN out of the build: today `SIGNER_PIN` is a
  build-time knob that puts the PIN in the image and in the build's
  environment, which is right for a development board and wrong for a
  device a user owns. A deployed device takes a PIN the user sets, on the
  device, at personalization — stored where the key is stored (milestone 2,
  [key-storage.md](key-storage.md)), with the try counter that locks — and
  the knob goes away: the image is built with no PIN at all, and what the
  gate proves changes with it, from "an image built without a PIN has no
  card in it" to "the shipped image carries no PIN and refuses to sign
  until one is set on the device". The console session then takes the PIN
  from the person at the board (a prompt, never an environment variable),
  and the threat model gains the line "the image does not contain the
  PIN" next to A17. Until milestone 2 exists there is no deployment image:
  every image is a development image.
- **A Nostr key on the device**: needs a secp256k1 backend that is not
  host-only.

## 4. Firmware-release manifest — host application done

`trusted-firmware` now parses a canonical manifest, applies target/size/
counter policy, displays a semantic review, and returns a DER signature over
SHA-256(manifest). What remains is bootloader integration: verify the image
hash, enforce the counter in protected storage, and validate the signature.
See [firmware-signing.md](firmware-signing.md). Which bootloader should do
it, and what one release signing for every Amperstrand firmware would need,
are compared, with no decision taken, in
[the research of 2026-12-21](research/2026-12-21-bootloaders-and-release-signing.md).
Of the candidates, `embassy-boot` has been run on this board's Renode
platform with the stack this firmware already uses: it swapped an
application in and put the old one back after an unconfirmed trial
([the experiment](research/experiments/2026-12-21-embassy-boot-f469/README.md)).

## 5. Nostr signer — host application done

`trusted-nostr` now parses unsigned NIP-01 events, enforces a configurable
policy (kinds, tags, content/tag bounds, clock skew, delegation), computes
the event ID on the device, and signs it with BIP340 Schnorr through
`SignBackend`. `signer-cli` provides `nostr sign`, `nostr pubkey`, `digest`,
and `status` against the simulator; the
[Nostr story](stories/sign-a-nostr-event.md) verifies the event ID and BIP340
signature independently and shows what the policy refuses. The simulator
uses a software secp256k1 key. See [nostr.md](nostr.md) and [cli.md](cli.md).

Next product layer: a keyless NIP-46 bridge in front of the trusted device
(see [nip46.md](nip46.md)), then the Satochip secure-channel client. `trusted-satochip` now has
the Nostr APDU layer (`INS 0x7C` P2=1 bypass, `INS 0x7B` sign) and a
`SatochipNostrBackend` adapter over `SatochipNostrCard`, with a mock card
test. The Rust client in `specte-rs` only exposes ECDSA `sign_hash`; add the
two commands there and implement the card trait. See
[satochip-nostr.md](satochip-nostr.md).

## 6. OpenPGP signer

OpenPGP signature packets and key formats are a larger parser surface. Start
with Ed25519/Curve25519 or RSA, keep the parser strict and bounded, and
display the signed digest, key fingerprint, and notation. This is a
separate application; it must not reuse the CA parser. See
[openpgp.md](openpgp.md) for the minimum viable shape and risks.

## 7. Hardening

- The random generator: the firmware reads it through the checks the
  manual leaves to software, refuses a generator that fails them, and its
  first audit record says what the generator did
  ([architecture.md, §6.1](architecture.md#61-where-a-devices-key-comes-from);
  [the research of 2026-12-21, §2.5](research/2026-12-21-hsm-practice-and-option-bytes.md#25-the-random-generator)).
  What remains: a run on the board with that code, and any statistical test
  of the generator's output.
- Audit records that cannot be rewritten. The chain is in every record, and
  `signer-cli audit verify` checks a log offline
  ([the story](stories/verify-the-audit-log.md)). What remains is what makes
  it matter: the reserved flash sector, and an anchor for the chain's head,
  without which a log cut short at its end verifies.
- Secure messaging on the APDU surface (SCP02-style or ECDH+AES).
- PIN entry on the device, never through the host.
- Anti-rollback / monotonic counter for release signatures.
- Independent security review before any production CA use.

## 8. Ecosystem

- PKCS#11 module: `CKM_ECDSA` as digest approval over profile APDUs, never
  labeled content-aware (done); `cmu`-like teaching CLI on `cryptoki` (next).
- Companion CLI for CA issuance and digest signing.
- Renode/bench lane in CI, gated by hardware availability.
