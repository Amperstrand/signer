# Verification

Last host run: 2026-12-20, Rust 1.99.0, Linux x86_64, OpenSSL 3.0.13, OpenSC
`pkcs11-tool`, OpenSSL `pkcs11-provider` 0.3, Python 3.12 with
`cryptography`, `secp256k1`, and `bech32`.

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
4. `cargo build --locked -p trusted-sim -p signer-cli -p trusted-pkcs11`
5. `cargo test --workspace --locked`, which includes the user stories
6. `cargo test --locked -p trusted-satochip --features mock`
7. `cargo check --locked -p trusted-core -p trusted-backend -p trusted-ca -p trusted-firmware -p trusted-nostr -p trusted-ui -p trusted-card -p trusted-display --target thumbv7em-none-eabihf`
8. `cargo build --locked -p signer-firmware --target thumbv7em-none-eabihf`
9. `cargo clippy --locked -p signer-firmware --target thumbv7em-none-eabihf -- -D warnings`
10. `cargo build --locked -p trusted-sim`
11. `python3 scripts/trusted/demo_cert_issue.py`
12. `scripts/story-docs.sh --check`: the walkthrough pages in `docs/stories/`
    are rendered again and must match what is committed

Step 12 compares only when `pkcs11-tool`, OpenSSL's `pkcs11-provider` and
Python `cryptography` are installed, because their scenarios are part of the
pages. CI installs them.

Optional (Renode installed): `./scripts/renode-smoke.sh` loads the blink
image, runs it for a second, and checks the PC is in flash past the reset
handler. It is not part of CI because Renode is not installed there.

## What the user stories prove

The stories in [`crates/signer-stories/features/`](../crates/signer-stories/features)
run the real tools against a simulator of their own and are rendered into the
[walkthroughs](stories/README.md). A story is listed here only for what its
`Then` steps assert.

| Story | Scenarios | What it proves, and with what |
|---|---:|---|
| [Inspect the signer](stories/inspect-the-signer.md) | 1 | the device lists two keys (P-256 for the CA, secp256k1 for Nostr) and an idle state |
| [Review before signing](stories/review-before-signing.md) | 3 | at the wire: the device shows a certificate, a Nostr event and a digest in full before anything is signed, and a refusal leaves no signature |
| [Sign a Nostr event](stories/sign-a-nostr-event.md) | 4 | the event ID is SHA-256 of the serialized event and the BIP340 signature verifies, both with libsecp256k1; `npub` and `note` decode to the pubkey and the ID; `nak` checks it when installed; an event naming another key, a disallowed kind and a stale timestamp are all refused with nothing signed |
| [Issue a certificate](stories/issue-a-certificate.md) | 3 | OpenSSL verifies the issued certificate against the CA root and reads back its subject, issuer, CA:FALSE, key usage and SAN; a name outside the policy and a request altered after signing are refused |
| [Sign a digest](stories/sign-a-digest.md) | 2 | the review says DIGEST ONLY; the raw signature verifies with the OpenSSL CLI after conversion to DER; a digest of the wrong length is refused |
| [Use standard HSM tooling](stories/use-standard-hsm-tooling.md) | 8 | through PKCS#11: `pkcs11-tool` lists, exports the certificate and signs; the signature verifies with OpenSSL; a wrong PIN is refused; OpenSSL's provider loads the key, which it cannot print; it signs, and `openssl ca` issues a certificate that chains to the root |
| [Talk to the card directly](stories/talk-to-the-card-directly.md) | 7 | the security rules at the wire: commit before approval is `6982`, reject then commit is `6985`, approval then commit returns a 64-byte result that verifies with the key read off the card, INS `0x54` is `6D00`, three wrong PINs lock the card, public keys can be read without a login and a logout closes the card; and the Python demonstration, written from the documentation alone, passes |

In all of them, every signing operation is matched by exactly one approval in
the device's audit log, and every refusal by no signature at all. A step
without a matching definition fails the run, so a story cannot quietly stop
checking something.

What the stories do not prove: that the tools' behaviour would be the same
against other versions of themselves (the pages pin one set), that the
simulator matches hardware, or anything about performance.

## What the Rust tests prove

| suite | count | proof |
|---|---:|---|
| `trusted-core` unit | 10 | approval-binding sensitivity, session wipe, clock provenance, stable error codes, DER signature conversion; every audit record is one line of JSON, with `null` where a field does not apply, and text that would break a line is escaped |
| `trusted-core` integration | 8 | PIN before session, no sign before approval, reject/cancel terminal, cleanup deauth, timeout, backend failure leaves no result, public-key failure fails closed, self-verify error fails closed |
| `trusted-backend` | 10 | sign/verify roundtrip, PIN enforcement and lockout, unknown key rejection, software vs generated origin, virtual-card session semantics, mock failure injection |
| `trusted-ca` | 14 | good CSR, unsupported extension, wrong SAN, missing KU, malformed DER, tampered PoP, DER signature roundtrip, KU parser, strict subject/DNS, byte-identical TBS, long-form TLV writer |
| `trusted-firmware` | 3 | good manifest review/sign, target/size/counter policy, malformed magic/version/trailing/non-printable rejection |
| `trusted-nostr` | 13 | NIP-01 parse/ID vector, malformed input, control/bidi rejection, policy matrix, policy JSON roundtrip and example config, device-pubkey binding, Schnorr sign/verify, PIN lockout |
| `trusted-satochip` | 3 | Nostr APDU shapes, bypass response parsing, backend routing to a mock card |
| `trusted-ui` unit | 1 | the display turns to the next page of a review and no further, and stays put without a layout |
| `trusted-display` unit | 9 | a review is shown in full: every field's value lines join back to its value, a page never ends on a field's name, and a 600-character value ends on screen; characters outside printable ASCII are a `?`; a wrap drops nothing and breaks prose after a space; titles, bands and every failure code take one line; only the buttons take a touch, not the edges of the panel nor the gap between them; a tap is a finger that stays on one button for several samples; ink lands where the layout says and nowhere in the margins |
| `trusted-card` integration | 12 | the card with no simulator: CA, digest, firmware-manifest and Nostr flows; PIN try counter and lockout; no APPROVE APDU; malformed Lc and wrong CLA; a result ends with its session; reject and cancel are terminal; public keys are read without the PIN and sign nothing; `TT_DEAUTH` ends the result, the session and the PIN state; every audit line is JSON; automatic approval does nothing until it is switched on; the display opens a review on its first page and does not follow the host's page reads |
| `trusted-sim` integration | 3 | the console drives the local actions and writes a PNG; the audit file holds one JSON line per record of a signing session; the documented defaults |
| `trusted-sim` card surface | 1 | an idle connection does not block another; both reach the same card |
| `trusted-client` unit | 2 | the session codes match the device's definitions; review pages parse, and a page must repeat the header of the review it belongs to |
| `trusted-pkcs11` unit | 8 | complete, non-NULL function list reporting 2.40 with the signer entries wired in; PIN padding and length rules; login and refusal return values; fail-closed classification; a hash is reduced to the order of the curve |
| `trusted-pkcs11` integration (`cryptoki`) | 1 | through the standard Rust client: token flags and ECDSA-only mechanisms; a listing in a stable order; no signature before login; wrong PIN refused and NUL-padded PIN accepted; login is token-wide; exactly one device signature per client signature; certificate key verifies the raw signature, also for a 20-byte and a 64-byte hash; the public key is the device's and a certificate of another key is refused; logout and last-session logout, which end the login on the device too |
| `signer-stories` unit | 6 | the walkthrough renderer: placeholders replace per-run values; audit records are counted, and a line that is not one JSON record is an error; the background is shown once and blank lines collapse; link anchors |
| `signer-stories` features | 1 | every feature file parses and has scenarios with steps |
| `signer-stories` documentation | 1 | every relative link in the front page and under `docs/` leads to a file or directory that exists and, when it names a heading, to that heading |

Total: 106 Rust tests, plus the 28 story scenarios (231 steps).

## What the demo proves

`scripts/trusted/demo_cert_issue.py` starts the simulator, generates a
disposable CA and device key, and drives the TCP card surface with a client
written from [apdu.md](apdu.md) alone. It writes machine-readable results to
`build/evidence/results.json`, and screenshots of the device's display.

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

Because it shares no code with the Rust client, it also proves that the
protocol is implementable from its documentation.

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

Each walkthrough page is a transcript of a run, so a claim can be read off
the step that made it and rerun with `cargo test -p signer-stories -- --name
<pattern>`.

- **OpenSSL verification**: [Issue a certificate](stories/issue-a-certificate.md)
  runs `openssl verify -CAfile`; the demo also writes
  `build/evidence/cert.pem.verify.txt`.
- **Digest signature**: [Sign a digest](stories/sign-a-digest.md) converts the
  raw `r||s` to DER with OpenSSL's ASN.1 template and verifies it with the
  OpenSSL CLI against the CA public key.
- **No host approval**: [Talk to the card directly](stories/talk-to-the-card-directly.md)
  sends INS `0x54` and gets `6D00`, and shows that committing before the
  device approves is `6982`. The demo asserts the same.
- **Result binding**: the demo's `result_cleared_after_cleanup`; after
  `cleanup`, `TT_RESULT_LEN` returns `6985`.
- **Nostr signature**: the story recomputes the event ID and verifies the
  BIP340 signature with libsecp256k1, and `nak verify` when installed. The
  demo repeats both with Python's `secp256k1` package.
- **One signature per approval**: every signing story ends with
  `the device audit log shows 1 approved signing operation`, which counts the
  records in the device's audit log.
- **Standard tooling**: [Use standard HSM tooling](stories/use-standard-hsm-tooling.md)
  shows every command and its output.
