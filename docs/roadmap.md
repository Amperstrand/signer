# Roadmap

The project is a trusted signer, not just a CA. The milestones below keep
the authorization model fixed and add interpreters, curves, and hardware.

## 0. Host prototype — done

- `no_std` core, CA application, digest application, firmware-manifest
  application, software/virtual/mock backends, simulator, OpenSSL-verified
  demo.
- 106 Rust tests, 28 user stories that run the real tools, and the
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
learning/testing. Next: `pkcs11-tool --test` coverage, a fork-safe story, and
the small gaps offered upstream to `native-pkcs11`.

## 2. Hardware-backed key storage — next

The current demo CA key is software and extractable. The first hardware
milestone must make the private key non-extractable:

- Option A: STM32F469 flash key behind RDP level 2 / PCROP, with a secure
  bootloader and attestation of the application image.
- Option B: JavaCard applet (IsoApplet is the leading P-256 candidate) over
  ISO 7816, with the `SignBackend` implementation talking APDUs.
- Option C: an external secure element with a documented, reviewed Rust
  driver.

Acceptance: key material never appears in host memory or logs; a host
compromise cannot export the CA key; independent review of the storage
path. Until then, do not describe the device as hardware-backed. The
options and their trade-offs are in [key-storage.md](key-storage.md).

## 3. Firmware integration

- `firmware/stm32f469` exists as a blink-only bring-up binary; replace the
  blink loop with a board transport (USB CCID/Escape or serial) that routes
  profile APDUs to `Terminal`.
- Wire the panel and the touch controller to `trusted-display`, which lays
  the `trusted-ui` screens out, draws them and recognises taps. It is tested
  on the host and draws the simulator's pictures; the board's part is the
  frame buffer, the display controller and the touch samples.
- Implement `TrustedClock` from the RTC and `SerialSource` from the
  hardware RNG.
- The blink image boots under Renode (`scripts/renode-smoke.sh`); add the
  signer transport and replay the APDU demo under Renode, then on the bench.
  The tier model and the ccid Renode lane to reuse are in
  [emulation.md](emulation.md).

## 4. Firmware-release manifest — host application done

`trusted-firmware` now parses a canonical manifest, applies target/size/
counter policy, displays a semantic review, and returns a DER signature over
SHA-256(manifest). What remains is bootloader integration: verify the image
hash, enforce the counter in protected storage, and validate the signature.
See [firmware-signing.md](firmware-signing.md).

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

- Hash-chained, authenticated audit records in a reserved flash sector.
- Secure messaging on the APDU surface (SCP02-style or ECDH+AES).
- PIN entry on the device, never through the host.
- Anti-rollback / monotonic counter for release signatures.
- Independent security review before any production CA use.

## 8. Ecosystem

- PKCS#11 module: `CKM_ECDSA` as digest approval over profile APDUs, never
  labeled content-aware (done); `cmu`-like teaching CLI on `cryptoki` (next).
- Companion CLI for CA issuance and digest signing.
- Renode/bench lane in CI, gated by hardware availability.
