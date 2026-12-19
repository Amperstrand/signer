# Signer prior art and library survey (2026-12-19)

Scope: Nostr signer, OpenPGP signer, and HSM/key-storage options for a
trusted STM32F469. Sources were web search and z.ai zread; local repos were
surveyed separately. This is a decision record, not an implementation claim.

## 1. Nostr signers and remote-signing patterns

| project | what it is | reuse / lesson |
|---|---|---|
| [`rust-nostr/nostr`](https://github.com/rust-nostr/nostr) (MIT) | Rust NIP implementation; `no_std` + `alloc`; NIP-01, NIP-19, NIP-46; Schnorr | Protocol oracle. Its embedded example warns of ~256 KiB heap for libsecp256k1 context, so it is too heavy as the sole on-device stack for this project. Use a minimal NIP-01 parser and a BIP340 backend. |
| `nostr` crate 0.45.11 | `no_std` with `alloc`; features `nip04/nip06/nip44/nip46/nip47`; `secp256k1` | Host CLI can use it as an independent oracle; do not pull all NIPs into firmware. |
| [`nak`](https://github.com/blueshift-gem/nak) / Nostr Army Knife | CLI/bunker; NIP-46 remote signing | Product UX reference: `bunker`, `sign event`, `--connect`. Our signer should expose a small CLI, not a full relay stack. |
| [`forgesworn/bark`](https://github.com/forgesworn/bark) | NIP-07 browser extension backed by NIP-46 | NIP-07 is a browser API; a hardware signer should be behind NIP-46, not expose a browser key. |
| [`forgesworn/heartwood`](https://github.com/forgesworn/heartwood) | keyless NIP-46 bridge for hardware signers (ESP32/Ledger) | Closest product shape: USB-tethered hardware signer + host bridge. Reuse the NIP-46 bridge idea later. |
| Passport Nostr signer | Hardware Nostr signer; nsec sealed | Prior art for trusted-display review and key sealing. |
| Satochip v0.14-0.2+ | JavaCard applet; Schnorr for Nostr without key tweaking | Optional key location. Requires `INS 0x7C` P2=1 bypass and `INS 0x7B` Schnorr; see `satochip-nostr.md`. |
| [`nostr-protocol/nips`](https://github.com/nostr-protocol/nips) | NIP-01, NIP-07, NIP-19, NIP-26, NIP-46 | Policy must deny NIP-26 delegation by default and must not trust host-supplied `id`/`sig`. |

**Decision:** keep the on-device Nostr path minimal: strict NIP-01 parser,
policy, event-ID computation, BIP340 signing through `SignBackend`. Use the
`nostr` crate or Python `secp256k1` only as a host-side oracle. A future
product can add a NIP-46 bridge (like Heartwood) in front of the trusted
signer; it must not move approval off the device.

## 2. OpenPGP signers

| project / crate | license | role | decision |
|---|---|---|---|
| [`pgp`](https://crates.io/crates/pgp) (rpgp) 0.22.1 | MIT OR Apache-2.0 | Pure-Rust OpenPGP; signing/encryption | Host oracle / future host CLI. It is std-oriented and large; do not put it in firmware. |
| [`sequoia-openpgp`](https://crates.io/crates/sequoia-openpgp) 2.6.0 | LGPL-2.0-or-later | Full OpenPGP implementation | Heavy; license review needed. Avoid for the embedded path. |
| [`openpgp-card`](https://crates.io/crates/openpgp-card) 0.7.4 | MIT OR Apache-2.0 | OpenPGP card client | Host oracle and reference for card semantics. Not a packet signer. |
| [`openpgp-card-tools`](https://crates.io/crates/openpgp-card-tools) 0.11.16 | MIT OR Apache-2.0 | CLI for OpenPGP cards | Product UX reference (`openpgp-card-tool` style). |
| [`openpgp-card-state`](https://crates.io/crates/openpgp-card-state) 0.4.3 | MIT OR Apache-2.0 | Device state storage | Reference for key metadata/state. |
| [`openpgp-ca`](https://crates.io/crates/openpgp-ca) 0.14.1 | MIT/Apache? | OpenPGP CA | Organizational CA patterns; not an embedded signer. |
| `rsop-oct` 0.1.12 | MIT/Apache? | SOP CLI for OpenPGP cards | Stateless OpenPGP CLI (SOP) is a good product interface to emulate. |
| GnuPG / `sq` | GPL / LGPL | Reference implementations | Use as independent verification oracle; do not link into firmware. |

**Decision:** OpenPGP is a separate application with a large parser surface.
Do not implement it in the first firmware. For host e2e, use `pgp` or
`openpgp-card` as an oracle; for the device, start with a bounded
signature-packet parser and a narrow algorithm profile (Ed25519/Curve25519
or RSA), and only after the Nostr/CA paths are stable.

## 3. HSM / key storage

| project | what it is | lesson |
|---|---|---|
| [`librekeys/pico-hsm`](https://github.com/librekeys/pico-hsm) | SmartCard-HSM-compatible firmware for RP2040/ESP32 | Validates "small MCU + card-style APDU surface" as an HSM. |
| [`mcarey42/pico2hsm`](https://github.com/mcarey42/pico2hsm) | Rust SmartCard-HSM firmware for RP2350 | Rust HSM firmware reference; compare key storage and APDU handling. |
| SmartCard-HSM / CardContact | Commercial card + open middleware | Middleware is open; card firmware is not. Use OpenSC as an interop oracle. |
| YubiHSM2 | Commercial HSM; capability-based objects | Capability model reused in `SignBackend` descriptors. |
| Nitrokey NetHSM / `nethsm` crate | Network HSM with Rust client | API shape reference; not an embedded target. |
| Satochip / SeedKeeper | JavaCard applets; BIP32, Schnorr, Nostr | Optional key location for Nostr; see §1 and `satochip-nostr.md`. |
| `specte-rs` Satochip client | Secure channel, PIN, BIP32, ECDSA `sign_hash` | Reuse the client/channel; add Schnorr commands. |
| `microfips` / `fips-lab` | Local STM32F469 no_std FIPS leaf + labgrid rig | Test-tier and target-build patterns; no Nostr/PGP. |
| `ccid-firmware-rs` | CCID firmware + Renode/labgrid lanes | Transport and Renode reference; profile seam. |

**Decision:** keep the `SignBackend` seam. The first hardware-backed
milestone should be either (a) Satochip Nostr keys via the existing
`specte-rs` client plus two Schnorr commands, or (b) an STM32 RDP/PCROP key
sector behind a secure bootloader. Do not claim hardware-backed until the
storage path is independently reviewed.

## 4. Libraries considered for this repo

| crate | version | license | no_std | use |
|---|---|---|---|---|
| `secp256k1` | 0.33.1 | CC0-1.0 | host/C | BIP340 Schnorr for the Nostr software backend and host verification |
| `p256` | 0.14 | Apache/MIT | yes | CA/digest P-256 |
| `sha2` | 0.11 | Apache/MIT | yes | SHA-256 |
| `serde_json` | 1.0 | Apache/MIT | yes (+alloc) | NIP-01 event parsing/serialization, policy config |
| `serde` | 1.0 | Apache/MIT | yes (+alloc) | policy/config derive |
| `bech32` | 0.12 | MIT | yes (+alloc) | NIP-19 `npub`/`note` (not yet used) |
| `clap` | 4.6 | MIT/Apache | no | host CLI |
| `cryptoki` | 0.12.1 | Apache-2.0 | no | future PKCS#11 provider |
| `pgp` | 0.22.1 | MIT/Apache | no | host OpenPGP oracle (future) |
| `openpgp-card` | 0.7.4 | MIT/Apache | no | host OpenPGP card oracle (future) |
| `nostr` | 0.45.11 | MIT | yes (+alloc) | host oracle / future NIP-46 bridge (not firmware) |
| `bitcoin_hashes` | 0.14 | Apache/MIT | yes | Satochip secure-channel adaptation |
| `aes`/`cbc` | 0.9/0.2 | Apache/MIT | yes | Satochip secure channel |
| `zeroize` | 1.9 | Apache/MIT | yes | secret scrubbing |

## 5. Product / e2e direction

1. **Nostr/CA/HSM product path (now):** `signer-cli nostr sign`,
   `nostr verify`, `ca issue`, `digest`, `keys`, and `status` drive the
   simulator, print the review, approve via the local console, sign, verify,
   and emit JSON. The user stories in `crates/signer-stories` verify the
   outputs independently and render the walkthrough pages. The same APDU
   flows can move to a device transport.
2. **NIP-46 bridge (next):** a host daemon that exposes a signer to Nostr
   clients (like Heartwood) but forwards signing to the trusted device. The
   bridge must not hold the key or approve.
3. **OpenPGP signer (later):** host `pgp`/`openpgp-card` oracle first; then a
   bounded device-side signature-packet profile.
4. **HSM product path:** digest signing + key listing + audit export; optional
   Satochip key location.

## 6. Gaps and risks

- No on-device test; Renode only boots the blink image.
- No hardware-backed key storage; simulator keys are software.
- No secure channel on the profile APDU surface.
- No NIP-46 relay/bunker integration; the CLI is a local simulator product.
- No OpenPGP implementation; only research.
- Nostr policy is device configuration loaded at boot; it is not runtime
  configurable over APDU (by design).

## 7. Local ecosystem survey (2026-12-19)

This section records what is actually checked out under `/storage/src` and
`/home/ubuntu/specte-virt`, so the next agent does not repeat the search.

### Nostr

| path | what | reuse |
|---|---|---|
| `/storage/src/cdk/crates/cdk-nostr` | `nostr-sdk` 0.44/0.45 keys, NIP-44, NIP-17 inbox, NIP-47 service | Independent host oracle for event IDs and Schnorr |
| `/storage/src/cdk/crates/cdk-integration-tests/tests/nwc_e2e.rs` | NIP-47 relay e2e | Relay e2e structure |
| `/storage/src/seedling-m1/internal/nip46` | Go NIP-46 client (`nostrconnect://`, kind 24133) | Peer for a future NIP-46 bridge |
| `/storage/src/seedling-m1/cmd/bboot-testsigner` | Go test signer with `-deny`/`-bad-secret` | Negative-path harness shape |
| `/storage/src/tollgate-rust-parity/.../nostr_event.rs` | 60-line NIP-01 + `sign_schnorr_no_aux_rand` | Minimal computation shape |
| `/storage/src/tollgate-lab/.../nostr_events.py`, `/storage/src/prta-rust-v2/lib/nostr.py` | Python event-ID/Schnorr via `coincurve` | Second independent oracle |
| `/storage/src/sim/tollgate-t-a7670g/main/nostr_event.c` | ESP32 C: cJSON + mbedTLS + libsecp256k1 | Embedded event-ID serialization pitfalls |
| `/storage/src/conwrt/scripts/generate_nostr_keypair.py` | Pure-Python bech32 npub/nsec | NIP-19 reference |

No local device-side Nostr signer or policy engine was found. The signer's
`trusted-nostr` is the first.

### Satochip / JavaCard / HSM

| path | what | caveat |
|---|---|---|
| `/home/ubuntu/specte-virt/specte-rs` branch `pr-gate-474`, `rust/satochip` | no_std Satochip client, secure channel, PIN, BIP32, authentikey pinning, T=1 | Not on `main`; no Schnorr constants/methods |
| `/storage/src/specter-javacard/tests/host/satochip-client` | MIT Satochip client, protocol spec, golden vectors, fuzz targets | `channel.rs::init_response` ignores the authentikey signature |
| `/storage/src/specter-javacard/tests/host/spec/satochip-protocol.yaml`, `spec/vectors/satochip-v*.yaml` | Machine-readable contract and chaincode/coordx vectors | `TAPROOT_TWEAK_PRIVKEY`/`SIGN_SCHNORR_HASH` only list code/handler |
| `/storage/src/satochip-applet-farm`, `/storage/src/cardbench-satochip/SatochipApplet` | Applet source v0.16-0.1, JUnit BIP340 tests | AGPL-3.0: read for semantics, do not copy |
| `/storage/src/specter-javacard` | MIT applets (SecureApplet, MemoryCard, SingleUseKey) + virtual-card harness | Reference for PIN/secure-channel and one-shot signing |
| `/storage/src/specter-diy/bootloader` | Signed-firmware bootloader for `stm32f469disco`: threshold ECDSA, anti-rollback, redundant copies | C; SD-card delivery; prior art for Option A key storage |
| `/storage/src/specter-diy/docs/t1-usart-fix.md`, `/storage/src/f469-disco/usermods/scard/` | F469 T=1 card reader over USART | Directly relevant to a board-as-reader Satochip path |
| `/storage/src/ccid-firmware-rs/docs/SECURITY_AND_BOOTLOADER.md`, `BOOTLOADER_OTA_PRACTICES.md` | RDP levels, WRP, PCROP, flash map, Specter bootloader integration | Design doc, not implemented |
| `/storage/src/microfips/docs/adr/0002-flash-key-storage.md` | Proposed `KeyStore`/F469 sector layout; states flash without RDP is convenience isolation | Proposed, not implemented |
| `/storage/src/microfips`, `/storage/src/fips-lab` | STM32F469 no_std FIPS leaf + labgrid rig patterns | "FIPS" here is Free Internetworking Peering System, not FIPS-140 |
| `/storage/src/vsmartcard` | vpcd/vpicc, pcsc relay | Simulator-to-pcscd attachment |

Not present locally: YubiHSM, SmartCard-HSM, Pico HSM source, SoftHSM, or a
third-party PKCS#11 module. SoftHSMv2 2.6.1 was installed from the
distribution during the work recorded in section 8.

### OpenPGP

No Rust OpenPGP code exists locally. The only artifacts are card harnesses:

- `/storage/src/ccid-firmware-rs/tests/soak/soak_04_openpgp.py` — raw
  OpenPGP card APDUs (SELECT AID, GET DATA tags, key slots).
- `/storage/src/ccid-firmware-rs/tests/soak/soak_07_gpg.py` — GnuPG
  `--card-status`/`--card-edit` through pcscd.
- `/storage/src/ccid-firmware-rs/tests/hardware/vpcd/test_smartpgp_lifecycle.py`
  and `setup_smartpgp.sh` — virtual SmartPGP card recipe.
- `/storage/src/ccid-firmware-rs/tests/hardware/nfc/j3r180_gpg_lifecycle.py`
  — J3R180 OpenPGP lifecycle. It embeds an org GlobalPlatform dev keyset
  inline; do not copy that into the signer repo.

The locally tested OpenPGP applet is SmartPGP built `rsa_up_to_4096` on a
J3R180. For a first card-backed PGP path, RSA-2048 has a local oracle;
Ed25519/Curve25519 is cleaner but has no local card oracle yet.

### Test/e2e patterns to reuse

- `/storage/src/ccid-firmware-rs/tests/ccid_harness.rs` and
  `tests/replay_seedkeeper.rs` — host characterization and APDU replay.
- `/storage/src/ccid-firmware-rs/fuzz/` — cargo-fuzz with "crash is a
  finding"; apply to the DER and JSON parsers.
- `/storage/src/ccid-firmware-rs/tools/boot-smoke/`,
  `docs/BOOT-SMOKE-GATE.md` — "compile-green ≠ boots"; turn the Renode smoke
  into a gate when Renode is in CI.
- `/storage/src/ccid-firmware-rs/tests/hardware/labgrid/` — lease, flash,
  record, release in a `finally`.
- `/storage/src/embassy-stm32f469i-disco/tests/on_target.rs` — 26
  `embedded-test` HIL tests over probe-rs with a phased runner.
- `/storage/src/microfips/crates/microfips-core/tests/golden_vectors*` —
  typed vector file with unknown-type rejection and deviations.
- `/storage/src/fips-lab/fips_lab` — board safety contract and preflight.
- `/storage/src/seedling-m1/scripts/sb-e2e.sh` — negative-path peer harness.

### Corrections applied to signer docs

- Satochip client locations: `specte-rs` branch `pr-gate-474` and the
  `specter-javacard` client, not `specte-rs` `main`.
- Satochip v0.16 Schnorr hazard: pre-0.16 `SignSchnorrHash` destroys the
  staged key; re-stage before every signature or refuse below v0.16.
- `INS_TAPROOT_TWEAK_PRIVKEY` is the applet's constant name.
- The Renode lane files cited in `docs/emulation.md` are in upstream
  `ccid-firmware-rs` at/after `f42d94e`; the local clone predates them.
- The virtual-card bridge is the `vjavacard` bridge in
  `ccid-firmware-rs/tests/hardware/host/vjavacard`, not a specte-rs bridge.

## 8. PKCS#11 module: standard libraries and tooling (2026-12-19)

Instruction for this round: where appropriate, use libraries and tooling that
are standard, or already in use in the ecosystem, instead of reinventing
them. The hand-written module that preceded this section had collected three
defects in one day (NULL function-list entries that crashed OpenSSL's
provider, a dropped `#[no_mangle]`, and a wrong signature encoding), which
is the argument for handing the PKCS#11 state machine to a framework.

### Candidates

| option | license | verdict |
|---|---|---|
| [`native-pkcs11`](https://github.com/google/native-pkcs11) 0.2.27 (Google) | Apache-2.0 | **chosen**. Trait-based module framework behind Google's platform key-store modules; repository active (pushes in December 2026) although the last crates.io release is May 2025 |
| `cosmian_pkcs11_module` 5.31 and the `*_pkcs11_loader` family (including `luna_pkcs11_loader`) | Business Source License 1.1 | excluded: source-available, not compatible with GPL-2.0-or-later |
| `kryoptic` 1.5 (latchset) | Apache-2.0 | a complete software token with its own storage, not a framework for a remote signing device |
| `siguldry-pkcs11`, `confium-pkcs11-server`, `pkcs11-proxy-ng` | various | remote-signing modules of the same shape as this one; not evaluated further |
| hand-written on `cryptoki-sys` | first-party | replaced |

Client and test tooling: OpenSC `pkcs11-tool` and `pkcs11-spy.so`, p11-kit,
OpenSSL `pkcs11-provider` 0.3 (Ubuntu 24.04), `cryptoki` 0.12 (the standard
Rust PKCS#11 client, Apache-2.0), SoftHSMv2 2.6.1 as the reference token,
and RustCrypto `p256` and `x509-cert`.

### Findings

- **`CKM_ECDSA` returns raw `r || s`.** PKCS#11 v2.40 section 2.3.1: "an
  ECDSA signature is an octet string ... the concatenation of the ECDSA
  values r and s ... For signatures created by a token, the resulting
  signature is always of length 2 nLen." SoftHSMv2 returns 64 bytes for
  P-256, and OpenSSL's provider converts that to DER itself. The module had
  been changed to DER on a false recollection of the specification; that was
  reverted. `pkcs11-tool` writes the raw pair, so verifying its output with
  `openssl dgst` needs the `openssl asn1parse -genconf` template.
- **What `native-pkcs11` provides**: a complete 2.40 function list (with
  `CKR_FUNCTION_NOT_SUPPORTED` where it does not implement a function),
  sessions, object search and attribute matching, sign contexts, and a
  `custom-function-list` feature for supplying `C_GetFunctionList` and
  registering a backend.
- **Where it differs from this signer**, and why `functions.rs` replaces
  those entries: the list advertises version 2.04 and `C_GetInfo` says 3.1;
  identity strings say "google"; the token has a protected authentication
  path and no login requirement; `C_Login` accepts anything;
  `C_GetSessionInfo` reports every session as logged in, which is why
  OpenSSL's provider never sent the PIN until the entry was replaced; the
  mechanism list includes RSA; `C_Sign` is called once for the length and
  again for the signature, so the backend caches the result per operation to
  keep one device signature.
- **`C_Verify` is not implemented**, and there is no hash-and-sign or digest
  mechanism: only `CKM_ECDSA` over a digest. OpenSSL's provider handles that
  by hashing in software ("try to keep digest on token but allow default to
  provide digests"). Verification is done with the exported certificate's
  key, as a CA does.
- **`PublicKey::to_der()` must return the raw SEC1 point**, not a
  SubjectPublicKeyInfo: the framework wraps the value in an OCTET STRING to
  form `CKA_EC_POINT`, and Google's Keychain backend feeds it
  `SecKeyCopyExternalRepresentation`. Public key objects get no
  `CKA_VERIFY`, so `pkcs11-tool` prints "Usage: none" for them.
- **A replacement cannot share a framework symbol**: both would be
  `#[no_mangle]` definitions of the same name. The replacements are
  `signer_C_*` and are wired into the function list.
- **OpenSSL `pkcs11-provider` 0.3**: probes `C_GenerateRandom` (8 bytes)
  after opening its first session; PKCS#11 URI `id=` is percent-encoded
  (`pkcs11:id=%01` is the byte `0x01`, `id=01` is the text "01", which cost
  an hour); decides whether to log in from `CKF_LOGIN_REQUIRED` and the
  session state; `openssl ca` and `openssl req -x509` work with provider
  keys, while `openssl x509 -req -CAkey` fails inside OpenSSL 3.0.13's own
  application code before any call to the module; and `OPENSSL_cleanup`
  calls `C_CloseSession` at process exit.
- **Tracing cannot be left on across process exit.** glibc runs the main
  thread's thread-local destructors before `atexit` handlers; the
  `tracing-subscriber` registry's per-thread state is among them, and a span
  created afterwards panics. The module is therefore silent by default (a
  no-op subscriber is installed before the framework initializes) and
  `SIGNER_PKCS11_TRACE` opts in to the framework's `RUST_LOG` tracing, with
  that caveat documented.

### Decisions

- `trusted-pkcs11` is `native-pkcs11` plus three small first-party files:
  the backend (three objects), the adapter (simulator, PIN login, the
  once-per-operation rule) and the replaced entries. The digest-signing APDU
  sequence lives once, in `trusted-client`, shared with `signer-cli`.
- Interoperability is tested with the real tools: the
  [HSM-tooling story](../stories/use-standard-hsm-tooling.md)
  (`pkcs11-tool`, the OpenSSL CLI, the OpenSSL provider and `openssl ca`) and
  `cargo test -p trusted-pkcs11` (`cryptoki`).
- Open: `pkcs11-tool --test`/`--test-fork`, fork safety, and offering the
  public-key `CKA_VERIFY` gap and the exit-safe tracing path upstream.

## 9. User stories as the end-to-end layer and as documentation (2026-12-19)

Instruction for this round: improve the project again, and build the
documentation out so that the tests which prove things also *are* the
documentation a reader can look at.

### Candidates

| option | verdict |
|---|---|
| shell end-to-end scripts (what existed: three of them, with Python checks) | replaced. Each checked one path, printed one line, and nothing showed a reader what had happened |
| `trycmd` 1.2 (documentation blocks that are executed) | attractive for CLIs, but it matches literal output, and this project's output is full of per-run values (keys, signatures, ports, times). It also has no notion of a narrative or an assertion on evidence |
| **`cucumber` 0.23** (the Rust Cucumber, Apache-2.0 OR MIT) | **chosen**. A `.feature` file is a user story in Given/When/Then; each scenario gets its own world, so each runs its own simulator; steps run the real tools; and a step without a definition can be made to fail the run |

Supporting choices: the stories record what each step did and render it as
Markdown themselves (about 600 lines with their tests) instead of adding a
second tool;
RustCrypto (`sha2`, `secp256k1`) for independent checks; OpenSSL's CLI for
verification and `asn1parse -genconf` for converting a raw `r || s` pair to
DER, which is the documented way to do it with standard tools.

### Findings

- **A Gherkin step without a matching definition is only "skipped", and the
  run still exits 0.** The runner turns on fail-on-skipped; without it a
  story can silently stop checking something. Two quoting mistakes in the
  feature files were caught only by that switch.
- **Cucumber `{string}` does not unescape, and Gherkin tables allow only
  `\n`, `\|` and `\\` as escapes.** A regex needle therefore has to be
  written as `"/\"all_passed\": true/"`.
- **The simulator served one TCP connection at a time.** A host that keeps a
  session open, which PKCS#11 modules do, blocked every other client. It now
  serves connections concurrently under the same per-APDU lock
  (`an_idle_connection_does_not_block_another`).
- **The simulator's screenshots were unreadable**: a hand-written 5x7 font
  read bit 6 of each 5-bit row. It is replaced by the public-domain `font8x8`
  crate, which removes about 200 lines and covers Latin-1 (the review uses a
  middle dot).
- **A run is not deterministic by itself.** Sources of difference between two
  runs, each now handled once: the order of a PKCS#11 listing (fixed in the
  module by serving search results in handle order), the length of an
  OpenSSL-generated request (random ECDSA nonce; the wire-level story uses a
  committed request), DER integer lengths, the module's absolute path, and
  every key, port and time (placeholders). The test is two runs diffed
  against each other and against the committed pages.
- **Removing generated pages is dangerous.** A filtered run once deleted a
  committed page. The renderer now replaces only the pages of features that
  actually ran, and a selection never writes to `docs/stories/`.

### Decisions

- `crates/signer-stories` holds six feature files, 27 scenarios and 208
  steps; `docs/stories/` holds the pages they render, and CI fails when a
  page differs from a fresh run. The three shell scripts are gone.
- The Python demonstration stays, as the only client implemented from the
  documentation alone, and a story runs it.
- Pictures of the simulator's display are captured with
  `scripts/story-docs.sh --images` and are not compared: they hold values
  from one run.
- The documentation around the stories was rewritten to describe what is:
  the front page, [comparison.md](../comparison.md) with sources read on
  2026-12-19, [use-cases.md](../use-cases.md),
  [development.md](../development.md), [cli.md](../cli.md) and
  [verification.md](../verification.md).

