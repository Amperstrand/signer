# Prior art and research basis

> Historical research from the 2026-12-17 prototype session, preserved for
> context. The implementation notes below are accurate except where the
> review changed the crate selection: the final code uses `p256` and `sha2`
> plus a small strict DER walker, not `x509-cert`/`der`/`ecdsa` directly.
> See [provenance.md](provenance.md).

All revisions were the default-branch HEAD on 2026-12-17, verified via `git
ls-remote` / GitHub API / docs.rs by the research pass. Every URL below was opened
during research. Findings that changed our design are marked **→ design impact**.

## 1. Firmware-as-card HSM products

### Pico HSM (polhenarejos/pico-hsm @ 9234b5c5, 2026-11-25)
- License AGPL-3.0 (community edition). mbedTLS + TinyUSB based; RP2040/ESP32-S3.
- The *reader firmware itself emulates a SmartCard-HSM-compatible card* behind its
  own USB CCID stack (ATR contains "HSM1s"); keys AES-256 MKEK-encrypted in flash;
  ECDSA up to P-521 incl. P-256 + SHA-256, PKCS#15 storage on card.
- https://github.com/polhenarejos/pico-hsm
- **→ design impact**: validates the "trusted application profile inside CCID
  reader firmware" shape used by this project. Code NOT reused (AGPL vs our
  GPL-2.0-or-later is one-way compatible; we prefer clean-room).

### SmartCard-HSM / CardContact/sc-hsm-embedded @ d840f2de (2026-12-02)
- Middleware BSD-3-Clause; **card firmware is NOT open source** (card is a
  commercial product; sc-hsm.com was unreachable during research — details taken
  from OpenSC wiki + driver source instead).
- Native cert format: CVC (card-verifiable certificates); PKCS#15 objects; ECC
  secp192r1/P-256/bp224/bp320; RSA-2048 needs extended APDUs.
- https://github.com/CardContact/sc-hsm-embedded , https://github.com/OpenSC/OpenSC/wiki/SmartCardHSM
- **→ design impact**: do not assume SC-HSM firmware is open source merely because
  its middleware is. Middleware *is* freely reusable as interop target.

### OpenSC (OpenSC/OpenSC @ abe198e9, 2026-12-16) — LGPL-2.1+
- `src/libopensc/card-sc-hsm.c`: card contract = CLA 0x80, INS 0x68 SIGN
  (P1 keyref, P2 algorithm e.g. ALGO_EC_SHA256, single extended APDU carrying the
  **pre-computed digest**; response = signature, driver converts ASN.1↔r‖s),
  INS 0x46 generate keypair, 0x20/0x24/0x2C PIN, 0x50 init-token; AID
  `E8 2B 06 01 04 01 81 C3 1F 02 01` + FCP proprietary tag 85.
- https://raw.githubusercontent.com/OpenSC/OpenSC/master/src/libopensc/card-sc-hsm.c
- **→ design impact**: `sc_hsm_set_security_env` sends nothing to the card — hashing
  is expected off-card. Confirms digest-only tokens; content-aware authorization
  cannot ride standard SC-HSM APDUs.

## 2. Software / virtual implementations

### SoftHSMv2 (opendnssec/SoftHSMv2 @ ad79831a, 2026-12-09) — BSD-2-Clause
- Full PKCS#11 software token over OpenSSL/Botan; registers CKM_ECDSA and
  CKM_ECDSA_SHA1/224/256/384/512 (SoftHSM.cpp `prepareSupportedMechanisms`).
- https://github.com/opendnssec/SoftHSMv2
- **→ design impact**: reference oracle for PKCS#11 semantics; not installable in
  this sandbox (no root) — noted in `history/BLOCKERS.md`; our shim semantics were validated
  against the spec text + python-pkcs11 instead.

### vsmartcard / VPCD (frankmorgner/vsmartcard @ 3e28d7ec, 2026-11-19) — GPL-3
- vpcd = pcscd reader driver; the *card emulator* (vpicc) connects via TCP
  localhost ports 35963/35964, 2-byte big-endian length framing, tiny verb set
  (APDU transmit / reset / power). Any process speaking that protocol becomes a
  real card for every pcscd application.
- https://frankmorgner.github.io/vsmartcard/virtualsmartcard/README.html
- **→ design impact**: our simulator's TCP card surface uses a VPCD-shaped
  2-byte-length framing (clean-room reimplementation), so the simulator can later
  attach to real pcscd via ifd-vpcd without code changes.

### YubiHSM2 SDK (Yubico/yubihsm-shell @ 17194d0e, 2026-12-16) — Apache-2.0
- Per-object immutable **capabilities** (sign-ecdsa, …) + domains + audit log;
  opaque objects have *no* crypto capability (storage only); ECDSA P-256 direct.
- https://docs.yubico.com/hardware/yubihsm-2/hsm-2-user-guide/hsm-2-cmd-reference.html
- **→ design impact**: capability-based authorization model adopted for backend
  key descriptors (KeyCapability flags).

## 3. JavaCard applets for non-extractable P-256 on J3R180/J3R200

Card context: J3R180/J3R200 are NXP JCOP3 (P60) JavaCards, JavaCard 3.0.4/3.0.5
runtime. Survey of open-source applets:

| Applet | Repo @ rev | License | Curves | JC req. | Middleware | Verdict |
|---|---|---|---|---|---|---|
| **IsoApplet** | philipWendland/IsoApplet @ 4cb18c48 (2026-11-22) | GPL-3.0 | RSA≤4096, **ECDSA P-256 (off-card hash)** | 3.0.4 | dedicated OpenSC driver `card-isoApplet.c` (present in master) | **most credible P-256 backend**; active |
| SmartPGP | ANSSI-FR/SmartPGP @ 8cd3addc (2026-09-19) | GPL-2.0 | P-256/384/521, brainpool; RSA≥2048 | **3.1.0+** (risky on JCOP3) | OpenPGP → OpenSC/GnuPG | best documented footprint (~23 kB code / ~10 kB data / ~2 kB RAM) but JC version risk |
| Satochip | Toporin/SatochipApplet @ 3e99a03a (2026-11-23) | AGPL-3.0 | **secp256k1 only** | 3.0.5 runtime feature (SVDP_DH_PLAIN_XY) | pysatochip (LGPL-3.0), no PKCS#11 | the card already provisioned here; NOT used for P-256 CA demo; 2FA/HMAC-signing pattern is a good WYSIWYS reference |
| status-keycard | keycard-tech/status-keycard @ 1f39c29c (2026-12-17) | Apache-2.0 | secp256k1 (+EdDSA/BLS in host lib) | 3.0.5 | keycard-go, no PKCS#11 | secure-channel reference (SC v2 ECDH+X.509 pairing) |
| PivApplet | arekinath/PivApplet @ 5cb14a9e (2022-08) | **no LICENSE file** | P-256/384 PIV | 3.0.4 | OpenSC PIV | legally unusable; stale 4 years |

- Non-existent repos often cited in blog posts (`javacard-openpgpcard`,
  `EasyRSA`, `Fidesmo/openpgp-applet`, `NQApplet`) were verified as 404 by
  `git ls-remote` — treat such references as folklore.
- **→ design impact**: for the physical endgame on J3R180/J3R200, IsoApplet
  (OpenSC-drivered P-256) is the primary candidate; Satochip stays as the
  secp256k1 wallet card. The backend trait here was designed so a JavaCard backend
  (sign-digest APDU, P-256) is a drop-in implementation.

## 4. PKCS#11 reality: where does hashing happen?

- OASIS PKCS#11 v2.40 Current Mechanisms §2.3.6 "ECDSA without hashing"
  (CKM_ECDSA: *caller supplies the digest*; "corresponds only to the part of ECDSA
  that processes the hash value") and v3.0 §2.3.13 "ECDSA with hashing"
  (CKM_ECDSA_SHA256 etc.: "computes the entire ECDSA specification, including the
  hashing" — token hashes raw data). URLs:
  https://docs.oasis-open.org/pkcs11/pkcs11-curr/v2.40/os/pkcs11-curr-v2.40-os.html
  https://docs.oasis-open.org/pkcs11/pkcs11-curr/v3.0/os/pkcs11-curr-v3.0-os.html
- OpenSC `pkcs11-tool --sign` calls `C_Sign` directly with no local hashing for
  ECDSA; `--hash-algorithm` is explicitly rejected for ECDSA mechanisms
  (src/tools/pkcs11-tool.c).
- libp11 (OpenSC/libp11, `src/p11_pkey.c`): OpenSSL's EVP layer hashes the message
  **locally** and libp11 forwards only the pre-computed digest via `CKM_ECDSA`
  (`pkcs11_ec_sign_raw`, "Sign digest input with EC private key via PKCS#11").
- rust-cryptoki 0.12.1 exposes both `Mechanism::Ecdsa` and
  `Mechanism::EcdsaSha256` (client side).
  https://docs.rs/cryptoki/latest/cryptoki/mechanism/enum.Mechanism.html
- **→ design impact (decisive)**: standard middleware can NOT satisfy
  content-aware authorization — the host middleware hashes locally and the token
  sees a digest. A PKCS#11 application that "submits complete content to its
  middleware" gets a digest-only token op. Therefore:
  1. our PKCS#11 shim treats `CKM_ECDSA` as **digest approval** (explicitly
     labeled, no content claims),
  2. the extension mechanism is the **companion client / profile APDUs** that
     transport original content to the terminal (as CCID Escape would on real
     hardware), and silent digest fallback is forbidden in the CA profile.

## 5. CCID Escape / PC/SC Part 10 (extension channel on real hardware)

- Applications call `SCardControl`; libccid implements
  `IOCTL_SMARTCARD_VENDOR_IFD_EXCHANGE = SCARD_CTL_CODE(1)` by sending the buffer
  as a CCID `PC_to_RDR_Escape` message; gated by
  `DRIVER_OPTION_CCID_EXCHANGE_AUTHORIZED` in the reader's Info.plist
  (https://github.com/LudovicRousseau/CCID/blob/master/SCARDCONTROL.md,
  src/ifdhandler.c, src/commands.c).
- Feature tag advertised via `CM_IOCTL_GET_FEATURE_REQUEST`:
  `FEATURE_CCID_ESC_COMMAND = 0x13`
  (https://raw.githubusercontent.com/LudovicRousseau/PCSC/master/src/PCSC/reader.h).
- **→ design impact**: the trusted profile's content-bearing APDUs are defined so
  they can ride (a) the profile's AID surface in normal XfrBlocks, or (b) CCID
  Escape on real hardware; both are extensions relative to standard CCID
  passthrough. ccid-firmware-rs already handles Escape 0xD0 diagnostics in
  firmware `ccid_core.rs`, so the firmware seam exists.

## 6. WYSIWYS practice (hardware wallets)

- Trezor: host sends structured `SignTx`; device streams back pieces and parses
  the full transaction itself before signing (messages-bitcoin.proto,
  trezor-firmware). Coldcard/Specter-DIY: PSBT in, on-device parse + explicit
  user approval, signed PSBT out (https://github.com/cryptoadvance/specter-diy, MIT).
- **→ design impact**: our content interpreter + review screen + approval binding
  follows the same doctrine; the CSR interpreter is the first of a family
  (PSBT/JSON/CBOR/digest interpreters share the same interface).

## 7. Rust crates selected (versions verified on docs.rs, 2026-12-17)

| crate | ver | license | no_std | role |
|---|---|---|---|---|
| der | 0.8.3 | Apache/MIT | yes (+alloc) | evaluated; final code uses a bounded strict walker instead |
| x509-cert | 0.3.2 | Apache/MIT | yes | evaluated; API mismatch led to the bounded walker |
| p256 | 0.14.0 | Apache/MIT | yes | ECDSA P-256 sign (RFC6979) / verify |
| ecdsa | 0.17.1 | Apache/MIT | yes | signature engine used through `p256` |
| sha2 | 0.11.3 | Apache/MIT | yes | SHA-256 |
| embedded-graphics | 0.8.2 | Apache/MIT | yes | evaluated; final simulator uses a small RGB565 renderer |
| png | 0.18 | Apache/MIT (host only) | no | screenshot encoding in simulator |

- The final implementation does not use `x509-cert`: the API mismatch would
  have consumed the session. It uses a bounded strict DER walker and verifies
  PoP with SHA-256 over the exact `certificationRequestInfo` bytes and a p256
  `VerifyingKey` (documented in [architecture.md](architecture.md)).
- rcgen 0.14 (host) was evaluated for the companion client but rejected in favor of
  Python `cryptography` 44.0.3 (already installed, generates CSRs, verifies certs)
  to keep the host toolchain dependency-free.
- x509-parser 0.18 (host, MIT/Apache) referenced for cross-checking DER in tests.

## 8. Licenses / compatibility summary

- This fork: ccid-firmware-rs is GPL-2.0-or-later (all first-party crates; vendor/
  BSP is 0BSD; mfrc522-pcd is GPL-3.0-or-later but unused by the trusted profile).
  New `trusted-*` crates declare GPL-2.0-or-later.
- Dependency licenses (Apache-2.0 OR MIT) are compatible with GPL-2.0-or-later via
  the "or-later" (GPLv3) option.
- specte-rs (MIT-declared, no LICENSE file shipped — see `history/BLOCKERS.md` B5): pattern
  reuse only; no source copied except where individually attributed.
- Pico HSM (AGPL-3.0), Satochip (AGPL-3.0): no code reused; protocol/idea only.


## 9. Local prior art (2026-12-19 survey)

- Nostr host/client oracles: `/storage/src/cdk/crates/cdk-nostr`
  (nostr-sdk), `/storage/src/seedling-m1/internal/nip46` (Go NIP-46 client),
  `/storage/src/tollgate-rust-parity/.../nostr_event.rs` (minimal NIP-01 +
  Schnorr), `/storage/src/tollgate-lab/.../nostr_events.py` and
  `/storage/src/prta-rust-v2/lib/nostr.py` (Python event-ID/Schnorr oracles).
- Satochip clients: `/home/ubuntu/specte-virt/specte-rs` branch
  `pr-gate-474` (`rust/satochip`, MIT) and
  `/storage/src/specter-javacard/tests/host/satochip-client` (MIT, protocol
  spec + golden vectors; authentikey check missing). Neither has Schnorr.
- Applet source for semantics (AGPL-3.0, read-only):
  `/storage/src/satochip-applet-farm`, `/storage/src/cardbench-satochip`.
- JavaCard/secure-channel and virtual-card harnesses:
  `/storage/src/specter-javacard` (MIT) and
  `/storage/src/ccid-firmware-rs/tests/hardware/host/vjavacard`.
- Bootloader/key storage: `/storage/src/specter-diy/bootloader`,
  `/storage/src/ccid-firmware-rs/docs/SECURITY_AND_BOOTLOADER.md`,
  `/storage/src/microfips/docs/adr/0002-flash-key-storage.md`.
- HIL/e2e patterns: `/storage/src/ccid-firmware-rs/tests/hardware/labgrid`,
  `/storage/src/embassy-stm32f469i-disco/tests/on_target.rs`,
  `/storage/src/microfips/crates/microfips-core/tests/golden_vectors*`,
  `/storage/src/fips-lab/fips_lab` (board safety/preflight), and
  `/storage/src/seedling-m1/scripts/sb-e2e.sh` (negative-path peer).
- No Rust OpenPGP code exists locally; the only OpenPGP artifacts are
  ccid-firmware-rs soak/lifecycle harnesses and SmartPGP setup scripts.
