# Architecture

Status: implemented as described. The firmware for the STM32F469 exists,
runs under Renode and, since 2026-12-20, boots on a board; hardware-backed
key storage, USB CCID and a wall clock on the device are not implemented.
See
[roadmap.md](roadmap.md), [emulation.md](emulation.md) and the
[firmware's README](../firmware/README.md).

## 1. Trust boundary

The **device is trusted; the host is not**. The host may send bytes, ask for
a review, say no (reject/cancel), and fetch a result. It may not approve.
Approval is a local UI event. The device interprets the content, applies
policy, builds the bytes to be signed, computes the digest, binds the
approval to the exact request, and only then asks a backend to sign.

```
untrusted host
  │  bytes / APDUs / digest
  ▼
trusted terminal (no_std core)
  ├─ bounded reception           trusted-core::Terminal
  ├─ content interpreter         Application::review
  ├─ policy                      trusted-ca / application
  ├─ review view + local approval trusted-ui + device UI
  ├─ approval binding            trusted-core::authz
  ├─ authoritative digest        Terminal::sign
  └─ backend sign/verify         trusted-backend
         │
         ▼
   key storage (software today; RDP/PCROP or JavaCard later)
```

Everything crossing the first boundary is adversarial input. The terminal
bounds it, parses it strictly, and rejects anything it does not fully
understand. There is no silent fallback from content-aware signing to
digest-only signing.

## 2. Crates

| crate | std? | role |
|---|---|---|
| `trusted-core` | no_std + alloc | `Terminal` dispatcher, `Application` trait, authorization state machine, approval binding, audit records, trusted clock; the checked read of a random generator (`rng`) |
| `trusted-backend` | no_std + alloc | `SignBackend` contract; `SoftwareBackend` (a key imported, or made from a generator), `VirtualCardBackend`, `MockBackend` |
| `trusted-ca` | no_std + alloc | strict PKCS#10 parsing, proof of possession, issuance policy, authoritative TBSCertificate, DER certificate assembly |
| `trusted-firmware` | no_std + alloc | firmware-release manifest parser, semantic review, policy, DER signature output |
| `trusted-nostr` | no_std + alloc (+ host software backend) | strict NIP-01 event parser, configurable policy, event-ID computation, BIP340 signing through `SignBackend` |
| `trusted-satochip` | host | optional Satochip Nostr APDU layer and `SignBackend` adapter over `SatochipNostrCard` |
| `trusted-ui` | no_std + alloc | the view model: which screen the device shows, and which display page of a review |
| `trusted-display` | no_std + alloc | the trusted display: layout for the 480×800 panel (wrapped, paged, nothing dropped), drawing with `embedded-graphics`, touch zones and tap recognition |
| `trusted-card` | no_std + alloc | the card's state, the APDU dispatcher of [apdu.md](apdu.md), and the local actions (approve, reject, cancel, page) |
| `trusted-sim` | host | the card behind a JSON console (the stand-in for touch) and a VPCD-shaped TCP surface; PNG screenshots |
| `trusted-pkcs11` | host | read-only PKCS#11 2.40 module on `native-pkcs11` for the simulator CA key; `pkcs11-tool`, OpenSSL provider and `cryptoki` tested |

Dependencies are deliberately small: `p256` 0.14, `sha2` 0.11, `zeroize`,
`embedded-graphics` 0.8 for the display, and host-side
`png`/`serde_json`/`getrandom` in the simulator and the stories. The CA crate
uses a bounded strict DER walker rather than a general ASN.1 stack; the
walker enforces definite lengths, minimal long form, bounds, and no trailing
bytes. X.509 verification is done externally by OpenSSL in the demo.

## 3. Session lifecycle

```
Idle
 └─ verify PIN (optional; may happen before begin)
 └─ begin(app, key, mechanism, total)
     └─ Receiving { total, received }
         └─ chunk*                    (bounded by MAX_CHUNK and total)
             └─ review
                 └─ Reviewing         (interpreter + policy + authoritative payload)
                     ├─ approve       (local UI only; binding stored)
                     │   └─ Approved
                     │       └─ sign   (recompute binding, digest, backend sign, self-verify)
                     │           └─ Completed
                     │               └─ result (application finalize)
                     ├─ reject        (terminal; no signature)
                     └─ cancel        (terminal; no signature)
```

Enforced invariants:

- **Bounded reception.** `total > MAX_CONTENT` (64 KiB) is rejected before
  any allocation. Chunks are capped at 255 bytes and may not exceed the
  declared total.
- **Approval binding.** `approve()` computes
  `SHA256("TTP-APPROVE-v1" ‖ app ‖ key ‖ mechanism ‖ content_hash ‖
  payload_len ‖ payload)`. `sign()` recomputes it; any mismatch fails
  closed with `ApprovalMismatch`.
- **No signature before approval.** `sign()` is only reachable from
  `Approved`; reject/cancel are terminal and never produce a signature.
- **Single active session.** A new `begin()` cancels the old one; cleanup
  and timeout wipe the buffers and deauthenticate the backend.
- **Result is session-bound.** The simulator only serves a result while the
  exact completed session is still active; a new session or cleanup clears
  it.
- **A login is bounded.** The idle bound (`IDLE_TIMEOUT_MS`, two minutes,
  the session timeout's number) counts on the trusted clock from the
  `VERIFY` and from every APDU since; with no session open, past it the
  terminal deauthenticates and writes one `expire` record (`idle`). A
  session that is open is `check_timeout`'s instead. `trusted-card` checks
  both before it answers an APDU, and the firmware's tick checks both
  without being asked ([apdu.md](apdu.md#a-login-that-is-left-idle)).

## 4. Applications

An `Application` has two jobs:

1. `review(content, key_id, clock, serial)` — parse the content, apply
   policy, build the authoritative payload, and return a `Review` with the
   fields to display and the bytes that will be signed.
2. `finalize(review, signature)` — compose the final result object (for the
   CA, the DER certificate; for digest signing, the raw `r||s` signature).

### 4.1 CA issuance

`CaApplication` accepts a PKCS#10 CSR and:

- parses it with the strict DER walker;
- verifies proof of possession with ECDSA P-256/SHA-256 over the exact
  `certificationRequestInfo`;
- allows only a single CN subject, at least one DNS SAN inside the allowed
  suffix, `keyUsage = digitalSignature`, and no extension other than SAN and
  keyUsage;
- builds the TBSCertificate on the device: v3, serial from the terminal RNG,
  validity from the trusted clock (clamped to policy), issuer from the CA
  identity, subject/SPKI from the verified CSR, basicConstraints CA:FALSE,
  keyUsage, SKI, AKI, SAN;
- hashes the TBS and asks the backend to sign the digest;
- assembles a DER `Certificate` with the signature converted from the
  backend's fixed-width `r||s` form to DER `SEQUENCE { r INTEGER, s INTEGER }`.

The host never supplies the TBS, the digest, the serial, or the validity.
The review screen shows the CA identity, subject, SANs, public-key
fingerprint, validity, key usage, and end-entity flag.

### 4.2 Explicit digest signing

`DigestApplication` accepts exactly 32 bytes. The review is labeled
**DIGEST ONLY** and explicitly says the terminal has not seen content. The
user approves the digest value; the terminal signs that digest directly.
This is the honest shape of a standard PKCS#11 `CKM_ECDSA` operation. It is
also the current building block for firmware-release signing, but a real
release workflow should add a manifest interpreter so the device verifies
release metadata rather than relying on a host-computed hash.

### 4.3 Firmware-release manifest

`FirmwareManifestApplication` parses a bounded canonical manifest (magic,
format version, target, release, image length, image SHA-256, anti-rollback
counter). It displays those fields, declares `Coverage::Semantic` because the
image itself is not seen, applies target/size/counter policy, and signs
SHA-256(manifest) after local approval. The output is a DER ECDSA signature.
The bootloader must verify the image hash and enforce the counter in
protected storage.

### 4.4 Nostr events

`NostrApplication` parses an unsigned NIP-01 event with exactly `pubkey`,
`created_at`, `kind`, `tags`, and `content`; `id` and `sig` are rejected. It
requires the event `pubkey` to equal the device's x-only Nostr key, applies a
device-configured `NostrPolicy` (loadable from a JSON policy file at boot;
allowed kinds/tags, content/tag bounds, clock skew, optional `client` tag,
delegation denial), computes the event ID
on the device, and displays every tag and the full content in chunks. The
authoritative payload is the 32-byte event ID; `Terminal::sign` asks the
secp256k1 backend for a BIP340 Schnorr signature. The host adds `id`/`sig`
and broadcasts; relay selection is outside the review.

### 4.5 Future applications

`AppId` reserves codes for plain text, binary artifacts, JSON, CBOR,
OpenPGP, PSBT, and unknown. OpenPGP signing should be a new `Application`
implementation with its own interpreter and a second curve/signature backend
(Ed25519 or RSA). It should reuse the same authorization and audit machinery
unchanged.

## 5. APDU surface

The profile AID is `F0 54 54 50 01`, CLA `0x80` (SELECT uses `0x00`). The
full contract, including status words and the digest flow, is in
[apdu.md](apdu.md). Summary:

| command | INS | purpose |
|---|---|---|
| SELECT | `A4` | select the profile AID |
| VERIFY | `20` | PIN; may happen before a session |
| TT_BEGIN | `50` | start a session; P1 app, P2 mechanism |
| TT_CHUNK | `51` | bounded content chunk |
| TT_REVIEW | `52` | interpret, apply policy, return review fields |
| TT_COMMIT | `57` | sign + finalize; only from Approved |
| TT_RESULT_LEN | `58` | length of the completed result |
| TT_RESULT_CHUNK | `59` | fetch a result chunk |
| TT_STATUS | `5A` | session state byte |
| TT_REJECT | `55` | host may only say no |
| TT_CANCEL | `56` | host may cancel |
| TT_PUBKEY | `5B` | a public key; needs the profile selected, not the PIN |
| TT_DEAUTH | `5C` | the host ends its own login; session, result and PIN state are gone |

There is **no APPROVE APDU**. A host that sends `0x54` gets `6D00`. The two
instructions a host can use without the PIN, `TT_PUBKEY` and `TT_STATUS`,
return public information and change nothing.

## 6. Backend contract

`SignBackend` exposes discovery, public keys, auth state, PIN verification,
sign-a-32-byte-digest, verify, cancel, and deauthenticate. Private key
material never crosses the trait. Backend classes are deliberately distinct
in the review/UI and docs:

- `SoftwareBackend`: real RustCrypto P-256, host-resident key, extractable
  by construction. Development/demo only.
- `VirtualCardBackend`: in-process ISO-style sign-digest card simulation;
  keys generated "on card", only public parts cross the API. Still a
  simulation sharing the host process.
- `MockBackend`: scripted test double for failure injection.
- future `JavaCardBackend` or an STM32 RDP/PCROP-protected key backend.

A backend must never be presented as hardware-backed unless its key
material is actually protected by hardware. The current demo uses the
software backend and says so.

### 6.1 Where a device's key comes from

The firmware's device makes its key at every boot, and the simulator at
every run, from a generator: the chip's random generator on the board, the
operating system's in the simulator. Both read it through one wrapper,
`trusted_core::rng::Checked`, over a `WordSource` that knows the generator
(the firmware's reads the RNG's registers; the simulator's calls
`getrandom`). The wrapper makes the two checks the reference manual of
the STM32F4 leaves to software
([the research of 2026-12-21, §2.5](research/2026-12-21-hsm-practice-and-option-bytes.md#25-the-random-generator)):

- **The continuous test.** Every word is compared with the one before it.
  A word that repeats it refuses the read, for good.
- **Recovery, counted.** A fault the generator reports is recovered from
  as the manual asks, by a reset and a word not used, and counted; past
  `MAX_RESETS` (3, since the device started) the read is refused, for good.

A refused read makes no key: the firmware says why it has no card to
offer, the simulator says why and writes nothing. A read that passes gives
a `GeneratorReport` with it, and `Terminal::record_key_generation` writes
it as the device's first audit record (§7). The generator then stays with
the card as the source of serial numbers, through the same wrapper: a
refusal there fails the certificate (`6985`, `reject:generator`), and a
digest, which needs no serial number, is unaffected.

What this is not: a statistical test of the generator's output, or a
proof that it is healthy. A word that differs from the one before it can
still be predictable, and a generator that never faults can still be
biased. The checks find a generator that is stuck, or that is asking to be
reset, and refuse to make a key from it.

## 7. Audit and clock

Audit records carry a monotonic sequence, operation kind, app, key id,
session id, content fingerprint, policy decision, signing outcome, trusted
clock timestamp, provenance, and the tag of the record before them. The
schema has no free-text field fed from request bytes.

One kind of record, `keygen`, is written once by a device, before it
answers anything, and says how its key was made: three typed fields, the
generator's name (compiled into the binary), the count of its resets, and
the continuous test's result (`passed`: a key is made only when it did).
Nothing of the key is in it. On every other record the three are `null`,
as every field that does not apply is.

The records form a hash chain. A record's tag is `SHA-256(tag of the record
before it ‖ the record's whole line)`, and the first record a terminal
writes says thirty-two zero bytes before it. So a record changed, removed or
reordered among those kept no longer follows from the one before it, and
`trusted_core::audit::verify_chain` names the first line that does not.
`signer-cli audit verify` runs it on a file ([cli.md](cli.md#checking-an-audit-log)),
with no device: the check is in the lines.

What the chain is not:

- **Not a signature.** Anyone can compute a chain: a log rewritten from its
  first line verifies.
- **Not anchored.** Nothing holds the head tag on the device. A log cut
  short at its end verifies, to another head, and so does one whose
  last record was changed. So the tag is a contract on the host side:
  `signer-cli audit export` writes it beside a log when the log is taken,
  and `audit verify --expect-head` holds a log to the one an auditor kept
  ([cli.md](cli.md#holding-a-log-to-its-head-tag)). It reaches as far as
  that tag was kept out of band: a tag rewritten beside the log passes its
  changed log, and a log rewritten whole passes against any tag taken from
  it.
- **Not a store.** The simulator's sink is a plain file. The firmware keeps
  its records in a queue that is read off its console and then gone, and
  each boot starts a chain from zero.

A record ring in a reserved flash sector, with an anchor for the head, is
the design still to build ([roadmap.md](roadmap.md#7-hardening)).

The terminal never treats a host timestamp as authoritative. Certificate
validity is computed from the `TrustedClock`, and so are the session
timeout and the idle bound, each as a difference between two readings of
one clock. The simulator uses the host wall clock and labels it
`host-sim-wall`; its console can move that clock forward (`advance-time`),
which is how a test or a story lets a bound pass, and nothing can move it
back. The firmware's clock counts from boot and labels every record
`firmware-uptime-no-rtc`; it runs on the device's timer, and nothing moves
it.

## 8. Testing strategy

- Unit and integration tests per crate, including negative paths and
  property-style mutation loops.
- `trusted-card` integration tests drive `apdu()`, the one dispatcher the
  simulator and the firmware both use, with no simulator, TCP or files.
- The checked read of a generator is tested by fault injection, with a
  scripted source: a repeated word, a reset, a fault in the word after a
  reset, a generator at fault on every word, resets adding up over the
  life of the device. The firmware's device is made from such a source on
  the host, through the code the board uses, and its refusals are seen
  there. Nothing of the chip's generator is in these tests.
- The Python demo drives the TCP card surface, generates a disposable CA and
  CSR, captures PNG screens, exercises reject/cancel/duplicate/malformed/
  oversized/digest/firmware-manifest/Nostr/lockout paths, and verifies the
  certificate with OpenSSL.
- `signer-cli` provides a host product path (`nostr sign`, `nostr verify`,
  `ca issue`, `digest`, `keys`, `status`).
- `signer-stories` runs user stories against the simulator with the real
  tools, the card protocol, OpenSSL and `pkcs11-tool`, and renders each run
  into the walkthroughs under `docs/stories/`. Every story asserts on the
  device's audit log, not only on what the software prints.
- `trusted-display`'s tests lay reviews out for the panel and check that
  nothing is dropped and that only the buttons take a touch; its `preview`
  example writes the screens as PNGs to look at.
- `signer-firmware`'s console is tested on the host with no hardware,
  including the session timeout, the idle bound and the touch seam.
- `cargo check --target thumbv7em-none-eabihf` proves the no_std crates
  compile for the STM32F469 target, and the gate builds the firmware's two
  images. Neither proves the board runs.
- Under Renode (`scripts/renode-smoke.sh`, `scripts/renode-firmware.sh`), on
  a host that has it: the blink image boots, speaks and keeps time, and the
  signer image without the panel answers its console through a whole session.

See [verification.md](verification.md) for the current evidence and the
exact boundary between host proof and hardware proof.

## 9. Current limits

- No physical STM32F469 run. The firmware (console, panel, touch) is built
  and runs under Renode without its panel; whether it boots on the board,
  whether the panel shows anything and whether the touch controller answers
  are not known. Its card transport is a serial console; USB CCID is not
  built, and which of the two HALs in the owner's projects carries it is an
  open decision.
- The firmware's device has no wall clock, no PIN set on the device (it is
  fixed when the image is built) and no Nostr key.
- The firmware reads its random generator through checks the manual leaves
  to software, and refuses to make a key from one that fails them; that
  those checks run on the chip's generator, and anything about that
  generator's health, is not proven ([§6.1](#61-where-a-devices-key-comes-from),
  [verification.md](verification.md#what-is-not-proven)).
- The Nostr key is a host software key in the simulator. The optional
  Satochip adapter is implemented as an APDU layer plus a card trait, but the
  real secure-channel client is not wired yet.
- No hardware-backed key storage; the demo CA key is software and
  extractable.
- No secure channel on the APDU surface; PIN and APDUs are plaintext.
- Audit records are hash-chained but neither signed nor anchored: a log
  rewritten whole, cut short at its end, or with its last record changed
  verifies ([§7](#7-audit-and-clock)).
- PKCS#11 is a read-only module for the simulator: it signs only after the
  device verifies the PIN, approves automatically in the simulator, and has
  not run against production middleware or hardware.
- OpenPGP is not implemented; Nostr and the firmware manifest are host-side
  applications only.

## 10. Licensing

GPL-2.0-or-later. RustCrypto dependencies are Apache-2.0 OR MIT. The
project re-implements patterns from `specte-rs` (MIT-declared) rather than
copying source; see [prior-art.md](prior-art.md) and the provenance notes.
