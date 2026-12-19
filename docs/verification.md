# Verification

Last host run: 2026-12-19, Rust 1.99.0, Linux x86_64, OpenSSL 3.0.13,
Python 3.12 with `cryptography`, `secp256k1`, and `bech32`.

## The rule

A host pass proves the application logic and the APDU contract. It does not
prove that the STM32F469 runs, that a key is hardware-protected, that the
LCD is trusted, or that a physical reader accepts the profile. Those claims
require the Renode and board lanes described in
[emulation.md](emulation.md).

## Commands

```bash
./scripts/test.sh
```

This runs, in order:

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo clippy -p trusted-satochip --features mock --all-targets -- -D warnings`
4. `cargo test --workspace --locked`
5. `cargo test -p trusted-satochip --features mock --locked`
6. `cargo check -p trusted-core -p trusted-backend -p trusted-ca -p trusted-firmware -p trusted-nostr -p trusted-ui --target thumbv7em-none-eabihf`
7. `cargo build -p signer-firmware --target thumbv7em-none-eabihf`
8. `cargo clippy -p signer-firmware --target thumbv7em-none-eabihf -- -D warnings`
9. `cargo build -p trusted-sim`
10. `python3 scripts/trusted/demo_cert_issue.py`
11. `./scripts/e2e-nostr.sh`
12. `./scripts/e2e-ca.sh`
13. `./scripts/e2e-pkcs11.sh`

Optional (Renode installed): `./scripts/renode-smoke.sh` loads the blink
image, runs it for a second, and checks the PC is in flash past the reset
handler. It is not part of CI because Renode is not installed there.

## What the Rust tests prove

| suite | count | proof |
|---|---:|---|
| `trusted-core` unit | 7 | approval-binding sensitivity, session wipe, clock provenance, stable error codes, DER signature conversion |
| `trusted-core` integration | 8 | PIN before session, no sign before approval, reject/cancel terminal, cleanup deauth, timeout, backend failure leaves no result, public-key failure fails closed, self-verify error fails closed |
| `trusted-backend` | 10 | sign/verify roundtrip, PIN enforcement and lockout, unknown key rejection, software vs generated origin, virtual-card session semantics, mock failure injection |
| `trusted-ca` | 14 | good CSR, unsupported extension, wrong SAN, missing KU, malformed DER, tampered PoP, DER signature roundtrip, KU parser, strict subject/DNS, byte-identical TBS, long-form TLV writer |
| `trusted-firmware` | 3 | good manifest review/sign, target/size/counter policy, malformed magic/version/trailing/non-printable rejection |
| `trusted-nostr` | 13 | NIP-01 parse/ID vector, malformed input, control/bidi rejection, policy matrix, policy JSON roundtrip and example config, device-pubkey binding, Schnorr sign/verify, PIN lockout |
| `trusted-satochip` | 3 | Nostr APDU shapes, bypass response parsing, backend routing to a mock card |
| `trusted-ui` | 1 | paging and action selection |
| `trusted-sim` integration | 6 | CA flow, digest flow, firmware-manifest flow, Nostr flow, PIN try counter, status JSON, no APPROVE APDU, malformed Lc, result session binding |
| `trusted-client` unit | 1 | the digest-signing session addresses the application and mechanism the device defines |
| `trusted-pkcs11` unit | 7 | complete, non-NULL function list reporting 2.40 with the signer entries wired in; PIN padding and length rules; login and refusal return values; fail-closed classification |
| `trusted-pkcs11` integration (`cryptoki`) | 1 | through the standard Rust client: token flags and ECDSA-only mechanisms; no signature before login; wrong PIN refused and NUL-padded PIN accepted; login is token-wide; exactly one device signature per client signature; certificate key verifies the raw signature; logout and last-session logout |

Total: 74 Rust tests (plus doc tests with zero cases).

## What the demo proves

`scripts/trusted/demo_cert_issue.py` starts the simulator, generates a
disposable CA and device key, and drives the TCP card surface. It writes
machine-readable results to `build/evidence/results.json`.

Current result: **all checks pass**, including:

- `review_accepted`, `certificate_issued`, `openssl_verify_ok`
- `no_signature_before_approval`, `duplicate_approval_refused`
- `reject_no_signature`, `cancel_no_signature`, `local_reject`,
  `local_cancel`
- `policy_reject_wrong_san`, `policy_reject_no_signature`
- `tampered_csr_rejected`, `malformed_der_rejected`, `oversized_rejected`
- `digest_review_accepted`, `digest_no_signature_before_approval`,
  `digest_signature_issued`, `digest_signature_valid`
- `firmware_manifest_review_accepted`,
  `firmware_manifest_no_signature_before_approval`,
  `firmware_manifest_signature_issued`,
  `firmware_manifest_signature_valid`
- `result_cleared_after_cleanup`, `approve_apdu_absent`,
  `malformed_apdu_rejected`, `pin_lockout`
- `nostr_review_accepted`, `nostr_no_signature_before_approval`,
  `nostr_signature_issued`, `nostr_signature_valid`,
  `nostr_policy_reject_wrong_kind`
- certificate fields: subject, SAN, KU, CA:FALSE, P-256, pubkey matches CSR
- `openssl verify -CAfile fixtures/ca_root.pem cert.pem` prints `OK`

The demo's CA and device keys are disposable test keys. The evidence
directory is ignored by git because it contains a private key.

## What is not proven

- Physical STM32F469 boot, USB/CCID enumeration, LCD/touch review.
- Renode execution of the signer profile/USB transport. The blink image
  boots under Renode via the optional `scripts/renode-smoke.sh`; that is a
  boot smoke test, not a signer test.
- Hardware-backed non-extractability (the demo uses `SoftwareBackend`).
- Secure messaging / PIN confidentiality on the wire.
- Tamper-evident audit storage.
- PKCS#11 is a read-only simulator module; production middleware and hardware are not exercised.
- Satochip-backed Nostr keys; OpenPGP signing.
- Resistance to physical attacks, fault injection, or side channels.

## Reproducing a specific claim

- **OpenSSL verification**: run the demo and inspect
  `build/evidence/cert.pem.verify.txt`.
- **Digest signature**: inspect `results.json` for
  `digest_signature_valid: true`; the host converts the terminal's raw
  `r||s` to DER and verifies with the CA public key using `Prehashed`.
- **No host approval**: the demo sends INS `0x54` and expects `6D00`; the
  simulator has no APPROVE handler.
- **Result binding**: after `cleanup`, `TT_RESULT_LEN` returns `6985`.
- **CLI end-to-end**: `./scripts/e2e-nostr.sh` runs `signer-cli nostr sign`,
  `nostr verify`, `keys`, and `digest`, then independently verifies the
  NIP-01 event ID, BIP340 signature, review content, NIP-19 `npub`/`note`,
  the key list, and P-256 digest signature. If `nak` is installed, the
  signed event is also checked by `nak verify` as a third-party oracle.
  `./scripts/e2e-ca.sh` issues a certificate through `signer-cli ca issue`
  and verifies it with OpenSSL. `./scripts/e2e-pkcs11.sh` drives the module with
  OpenSC `pkcs11-tool` (slots, mechanisms, objects, certificate export,
  digest signing, a wrong PIN) and verifies the signature against the
  exported certificate with the OpenSSL CLI; where OpenSSL's PKCS#11
  provider is installed it also loads the key, signs, runs `openssl ca`, and
  verifies the issued certificate against the root. It asserts one device
  signature per client signature. `cargo test -p trusted-pkcs11` repeats the
  login rules through the `cryptoki` client.
- **Nostr signature**: the demo computes the NIP-01 event ID with Python
  `hashlib` and verifies the 64-byte BIP340 signature with the `secp256k1`
  package; `results.json` reports `nostr_signature_valid: true`.
