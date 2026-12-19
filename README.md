# signer

[![CI](https://github.com/Amperstrand/signer/actions/workflows/ci.yml/badge.svg)](https://github.com/Amperstrand/signer/actions/workflows/ci.yml)

A trusted signer for the **STM32F469**: the device is trusted, the host is
not. Content is interpreted on the device, the user approves it on the
device's own display, and only then does the device sign. The first working
application is a small certificate authority; the same session machinery
also provides explicit digest signing for HSM-style operations.

> **Status: host-verified prototype, not production hardware.** The Rust
> core is `no_std` and cross-compiles for `thumbv7em-none-eabihf`, but the
> current backend is a software backend used by the simulator. Physical
> STM32F469, secure key storage, a real trusted display, the signer Renode
> lane, and a hardware-backed backend are not yet implemented. See
> [docs/verification.md](docs/verification.md) for exactly what is proven.

## What works today

- **Trusted terminal core** (`trusted-core`): bounded content reception,
  content interpreters, review views, an approval state machine, approval
  binding to the exact request, audit records, and a trusted-clock seam.
- **CA application** (`trusted-ca`): strict PKCS#10 parsing, proof-of-
  possession, a narrow issuance policy, authoritative TBSCertificate
  construction on the device, SHA-256 digest, backend ECDSA P-256 signing,
  and DER certificate assembly. OpenSSL verifies the result in the demo.
- **Explicit digest signing** (`DigestApplication`): the host submits a
  32-byte digest, the device labels it **DIGEST ONLY**, the user approves,
  and the device signs that digest. This is the honest shape of an HSM
  `CKM_ECDSA` operation; it never claims content awareness.
- **Firmware-release manifest** (`trusted-firmware`): a bounded canonical
  manifest (target, release, image length, image SHA-256, anti-rollback
  counter) is parsed on the device, displayed as a **semantic** review, and
  signed after local approval. The bootloader must still verify the image
  hash and counter.
- **Nostr event signer** (`trusted-nostr`): unsigned NIP-01 events are
  parsed strictly, checked against a device-configured policy (loadable from
  `config/nostr-policy.json`), the event ID is computed on the device, and
  the event is signed with BIP340 Schnorr after local approval. The host
  chooses relays and broadcasts.
- **Host CLI** (`signer-cli`): `nostr sign`, `nostr pubkey`, `ca issue`,
  `digest`, `keys`, and `status` against the simulator. It prints the review,
  approves through the simulator console, signs, verifies the signature, and
  emits JSON. `scripts/e2e-nostr.sh` and `scripts/e2e-ca.sh` are
  independently verified in CI.
- **PKCS#11 module** (`trusted-pkcs11`): a read-only PKCS#11 2.40 token for
  the simulator's P-256 CA key and certificate, built on Google's
  `native-pkcs11` framework. OpenSC `pkcs11-tool` lists it and signs;
  OpenSSL's PKCS#11 provider loads the key, signs, and runs `openssl ca`
  against it; the Rust `cryptoki` client is the in-process test.
  `scripts/e2e-pkcs11.sh` is the compatibility test; see `docs/pkcs11.md`.
- **Optional Satochip Nostr key** (`trusted-satochip`): the APDU layer for
  Satochip v0.14-0.2+ Nostr Schnorr (`INS 0x7C` bypass, `INS 0x7B` sign) and
  a `SignBackend` adapter over a card trait. The real secure-channel client
  is the remaining adapter.
- **Backends** (`trusted-backend`): software, virtual-card, and mock
  implementations behind one `SignBackend` contract. Private key material
  never crosses the backend API.
- **Simulator** (`trusted-sim`): headless 480×800 review screens, JSON
  console as the local-approval channel, and a VPCD-shaped TCP APDU surface.
- **Demo** (`scripts/trusted/demo_cert_issue.py`): generates a disposable
  CA, issues a certificate through the terminal, verifies it with OpenSSL,
  and exercises reject/cancel/duplicate/malformed/oversized/digest/firmware-
  manifest/Nostr/lockout paths.
- **Board smoke test** (`firmware/stm32f469`): a blink-only binary that
  links for `thumbv7em-none-eabihf`; it has not been run on hardware and is
  not a signer firmware yet.

## Repository layout

```
crates/trusted-core/      no_std terminal, authz, audit, clock, app traits
crates/trusted-backend/   software / virtual-card / mock backends
crates/trusted-ca/        PKCS#10 -> policy -> TBS -> certificate
crates/trusted-firmware/  firmware-release manifest application
crates/trusted-nostr/     NIP-01 event parser, policy, BIP340 signer app
crates/trusted-client/    host TCP card/console client for the simulator
crates/trusted-satochip/  optional Satochip Nostr APDU layer + backend adapter
crates/signer-cli/        host CLI: nostr sign, digest sign, keys, pubkey, status
config/nostr-policy.json  example device-owned Nostr policy
crates/trusted-ui/        renderer-agnostic review view model
crates/trusted-sim/       host simulator + TCP card surface + PNG screens
crates/trusted-pkcs11/    read-only PKCS#11 2.40 module on native-pkcs11 (simulator CA key)
scripts/trusted/          end-to-end demo and evidence generator
scripts/e2e-nostr.sh     CLI e2e: Nostr + digest, independently verified
docs/                     architecture, threat model, APDU contract, CLI, roadmap
docs/research/            prior-art and library survey (Nostr/PGP/HSM)
docs/nip46.md             keyless NIP-46 remote signer bridge design
docs/history/             the original prototype reports, kept verbatim
provenance/patches/       the three original ccid-firmware-rs patches
firmware/                 STM32F469 blink-only bring-up binary + notes
```

## Quick start

```bash
# host tests + lint + target check + demo
./scripts/test.sh

# just the simulator (card surface on 127.0.0.1:7432, console on stdin/stdout)
cargo run -p trusted-sim

# optional: boot the blink image under Renode (requires `renode` on PATH)
./scripts/renode-smoke.sh

# in another shell, run the end-to-end demo against a fresh simulator
python3 scripts/trusted/demo_cert_issue.py

# host CLI: start the simulator, sign a Nostr event, verify it, and print JSON
target/debug/signer-cli nostr sign --event event.json --set-pubkey --json

# full CLI e2e (Nostr + digest + CA issuance), independently verified
./scripts/e2e-nostr.sh
./scripts/e2e-ca.sh

# PKCS#11 compatibility: pkcs11-tool, OpenSSL provider and CA (opensc, pkcs11-provider)
./scripts/e2e-pkcs11.sh
```

The demo writes disposable keys and evidence to `build/evidence/`. The CA
and device keys it generates are **test-only**; nothing in that directory
belongs in production.

## Security model in one paragraph

The host may send bytes, ask for a review, say **no** (reject/cancel), and
fetch a result. It may **not** approve: approval is a local UI event. The
device parses the content itself, applies policy, builds the bytes to be
signed, computes the digest, binds the approval to the exact request, and
only then asks the backend to sign. A digest-only operation is labeled as
such and never silently becomes content-aware. See
[docs/threat-model.md](docs/threat-model.md) for assets, adversary goals,
controls, and explicit gaps.

## Roadmap

1. Hardware-backed key storage on the STM32F469 (RDP/PCROP, or a JavaCard
   backend over ISO 7816), and a real LCD/touch approval path.
2. Firmware integration: feature-gated APDU seam in a CCID/USB transport,
   then Renode and bench validation.
3. Bootloader integration for the firmware manifest: verify the image hash,
   enforce the counter in protected storage, and validate the signature.
4. Satochip-backed Nostr keys and OpenPGP signing as additional
   `Application`/`SignBackend` implementations; neither changes the
   authorization model.
5. Authenticated, hash-chained audit records in flash; secure messaging on
   the APDU surface.

See [docs/roadmap.md](docs/roadmap.md) for the sequence and the reasons,
[docs/key-storage.md](docs/key-storage.md) for the hardware-backed key
options, and [docs/emulation.md](docs/emulation.md) for the host/Renode/
bench tiers, and [docs/labgrid.md](docs/labgrid.md) for the current
STM32F469 places and the read-only status commands.
For the current security posture and reporting, see
[SECURITY.md](SECURITY.md).

## Related projects

- [`specte-rs`](https://github.com/Amperstrand/specte-rs) is a trusted
  device on the same STM32F469 platform. This project follows the same
  host-first test tier pattern (unit → loopback/simulator → Renode → bench)
  and reuses the same BSP/HAL family, but the signer is a separate
  application; no specte-rs source is copied.
- [`ccid-firmware-rs`](https://github.com/Amperstrand/ccid-firmware-rs) is
  where the trusted-HSM profile was originally prototyped. Its Renode and
  CCID lanes are the reference for the hardware integration.

## Provenance

This tree is a clean extraction of the trusted-HSM prototype originally
built as an optional application profile inside
[`ccid-firmware-rs`](https://github.com/Amperstrand/ccid-firmware-rs) at
commit `f42d94e`. The original reports and patch series are preserved under
`docs/history/` and `provenance/patches/`; the review fixes are listed in
[docs/provenance.md](docs/provenance.md).

## License

GPL-2.0-or-later. See [LICENSE](LICENSE). Third-party RustCrypto
dependencies are Apache-2.0 OR MIT.
