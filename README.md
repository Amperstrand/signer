# signer

[![CI](https://github.com/Amperstrand/signer/actions/workflows/ci.yml/badge.svg)](https://github.com/Amperstrand/signer/actions/workflows/ci.yml)

**A trusted signer for keys that must not live on the computer that uses
them.** The device reads what it is asked to sign, shows it on its own
display, and signs only after a person approves it there. The host computer is
treated as untrusted: it may ask, it may be refused, and it may fetch a
result. It cannot approve.

It is built for an STM32F469 board with a touchscreen and runs today in a
simulator on your desk. One device holds several applications that share the
same review-and-approve machinery: a certificate authority, a Nostr event
signer, firmware-release manifests, and the plain "sign this digest" operation
every HSM offers. The CA key is also reachable through standard PKCS#11
tooling, so `pkcs11-tool` and OpenSSL can use it without knowing anything
about this project.

> **Status: host-verified prototype, not production hardware.** The device
> logic is `no_std` Rust that cross-compiles for `thumbv7em-none-eabihf`.
> It runs in the simulator against a software key, its firmware runs
> under Renode, and on 2026-12-20 it booted on one board (the checks that
> need no finger; nobody has tapped or seen the panel yet). The keys are
> not yet protected
> by hardware, and nothing has been independently audited. See
> [what is proven](#what-is-proven-and-what-is-not) and
> [SECURITY.md](SECURITY.md).

## Why

A hardware security module keeps a key safe and signs whatever the host asks
for. That protects the key, not the owner: on a compromised computer, malware
with an open HSM session can have any certificate or document signed, because
the HSM never shows anyone what it is signing. Hardware wallets do show what
they sign, but they review coins and transactions, not certificates, and they
do not plug into PKI tooling.

This project takes the second approach and applies it to keys outside
wallets. Three rules make it work:

1. **The device interprets the request itself.** It parses the certificate
   request, the Nostr event or the firmware manifest, checks it against a
   policy the host cannot change, and builds the bytes to be signed. The host's
   description of a request counts for nothing.
2. **Approval is a local act.** The review appears on the device's own
   display; approving it is a touch on that device. There is no instruction a
   host can send to approve, and an approval is bound to the exact request
   that was reviewed. A changed request needs a new approval.
3. **A digest is called a digest.** When something only needs a digest signed
   (PKCS#11, pre-hashed data), the device shows the digest and says plainly
   that it has not seen the content.

![A certificate request under review on the device's display](docs/stories/images/review-before-signing-a-certificate-request-is-shown-in-full-before-anything-is-signed-1.png)

_The simulator's display while a certificate request waits for approval (the
first of two pages): the key, the issuer, the subject, the names, the public
key and its fingerprint, the validity the policy allows. The second page
holds the type of certificate. The footer names the page and the start of the
hash of the bytes that would be signed; REJECT and APPROVE are at the
bottom, and nothing is signed until one of them is touched._

## What you can do with it

Each row links to a walkthrough produced by running the story: the commands,
what the device showed, and every check with its result.

| To do this | You run | The device shows you | Walkthrough |
|---|---|---|---|
| Sign a digest (the HSM operation) | `signer-cli digest --hash <64 hex digits>` | the digest, the key, and **DIGEST ONLY - the terminal has NOT seen any content** | [Sign a digest](docs/stories/sign-a-digest.md) |
| Sign a Nostr event with a key that never leaves the device | `signer-cli nostr sign --event event.json --set-pubkey` | kind, author, time, tags, the content, and the event ID it computed | [Sign a Nostr event](docs/stories/sign-a-nostr-event.md) |
| Issue a certificate | `signer-cli ca issue --csr device.csr --out device.der` | subject, names, public key, fingerprint, validity, key usage, end-entity or CA | [Issue a certificate](docs/stories/issue-a-certificate.md) |
| Use the CA key with tools you already know | `pkcs11-tool --module libtrusted_pkcs11.so ...`, `openssl ca` | nothing: PKCS#11 has no approval step, so this is the digest operation | [Use standard HSM tooling](docs/stories/use-standard-hsm-tooling.md) |
| Refuse something | press **REJECT** on the device | nothing is signed, and the audit log records the refusal | [Review before signing](docs/stories/review-before-signing.md) |
| Integrate it into your own tooling | speak the card protocol: a handful of APDUs | the same reviews | [Talk to the card directly](docs/stories/talk-to-the-card-directly.md) |
| Check what a device holds | `signer-cli keys`, `signer-cli status` | two keys: the CA's (P-256) and the Nostr key (secp256k1) | [Inspect the signer](docs/stories/inspect-the-signer.md) |
| Check that an audit log is whole | `signer-cli audit verify evidence/audit.jsonl` | nothing: an auditor's check of a log, made with no device | [Verify the audit log](docs/stories/verify-the-audit-log.md) |

## How it works

```mermaid
flowchart LR
    subgraph host["Host computer (untrusted)"]
        A[CA software, Nostr client, PKCS#11 tools] -->|request| B[signer-cli or the PKCS#11 module]
    end
    B -->|"bytes only: submit, review, reject, fetch"| C
    subgraph device["Signer (trusted)"]
        C[Card interface] --> D[Interpreter: parses the content]
        D --> E[Policy]
        E --> F[Review on the device display]
        F -->|"approve: a touch on the device"| G[Build the bytes to sign, hash them]
        F -->|"reject"| X[Nothing is signed]
        G --> H[Key and signature]
    end
    H -->|"signature only"| B
```

A request goes through one signing session, from begin to commit, and the
approval is tied to it:

```mermaid
sequenceDiagram
    participant H as Host (untrusted)
    participant S as Signer
    participant U as You
    H->>S: certificate request
    S->>S: parse it, apply policy, build the certificate to sign
    S->>U: show what will be issued
    U->>S: approve on the device
    S->>S: hash the certificate, sign the hash
    S-->>H: certificate
```

If you reject, cancel, or simply do nothing, the session ends without a
signature. If the host changes one bit of the request after the review, the
commit is refused. Everything is recorded in an audit log on the device.

The device logic is independent of where the key lives: a `SignBackend`
trait with a software backend today, and room for a secure element or a
smart card. For the full design, see [docs/architecture.md](docs/architecture.md)
and [docs/threat-model.md](docs/threat-model.md).

## Quick start

You need Rust, `openssl`, and Python 3 with `cryptography` for the
demonstration. `pkcs11-tool` (OpenSC) and OpenSSL's `pkcs11-provider` are
optional and unlock the HSM-tooling stories.

```console
$ cargo build -p trusted-sim -p signer-cli
$ target/debug/signer-cli digest \
    --hash 0000000000000000000000000000000000000000000000000000000000000001 \
    --evidence-dir /tmp/evidence
Signing key: id 1, sha256 b42d8cb9dd9e02f6 (8 of 32 bytes)
Operation: Sign a 32-byte digest (digest approval)
Digest (hex): 0000000000000000000000000000000000000000000000000000000000000001
Coverage: DIGEST ONLY - the terminal has NOT seen any content
4013145788452e63d95146997cfa2072d7440a561fe0e6ae36d002fc20b66bd34d9883da25709d250d4f3b595fd2024dc86734ec2d9ed83f888d2727133c3064
```

The lines before the signature are what the device shows. The key's
fingerprint and the signature differ in every run: each run makes a fresh
key. In the simulator
the device approves itself (it has no screen to touch), so **every run signs**;
on hardware this is the moment you would accept or refuse.

`--evidence-dir` keeps what the run left behind: the audit log and the CA's
root certificate. Every signature has exactly one approval in it:

```console
$ grep -c '"op":"sign"' /tmp/evidence/audit.jsonl
1
$ grep -c '"op":"approve"' /tmp/evidence/audit.jsonl
1
```

Each record carries the hash of the one before it, so the log can be
checked later for a record changed, removed or reordered. The check needs
no device:

```console
$ target/debug/signer-cli audit verify /tmp/evidence/audit.jsonl
audit chain OK (6 records)
head tag: <64 hex digits>
```

What that does and does not find is in
[Verify the audit log](docs/stories/verify-the-audit-log.md).

From there:

```console
$ # a Nostr note, signed on the device
$ target/debug/signer-cli nostr sign --event event.json --set-pubkey
$ # a certificate for a device on your network (the request must use an EC P-256 key)
$ openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout device.key \
    -subj /CN=router-001.lab.invalid -addext subjectAltName=DNS:router-001.lab.invalid \
    -addext keyUsage=digitalSignature -outform DER -out device.csr
$ target/debug/signer-cli ca issue --csr device.csr --out device.der --evidence-dir /tmp/evidence
$ openssl verify -CAfile /tmp/evidence/ca_root.pem device.der
$ # the same CA key as a PKCS#11 token
$ cargo build -p trusted-pkcs11
$ pkcs11-tool --module target/debug/libtrusted_pkcs11.so --show-info --list-slots --list-mechanisms
```

Each `signer-cli` command starts its own simulator with a fresh key, which is
fine for trying things out. To keep one identity across commands, run the
simulator yourself and attach to it; [docs/pkcs11.md](docs/pkcs11.md) shows
how, and [docs/cli.md](docs/cli.md) documents every command.

## What is proven, and what is not

| Proven, by tests you can run | Not proven |
|---|---|
| No signature without an approval made on the device; there is no instruction a host can send to approve | A finger's tap approving on the board, and the panel showing the review: the touch controller answers there, but nobody has tapped and no eye has seen the panel |
| The firmware boots on the board: on 2026-12-20 its image booted on an F469I-DISCO, the touch controller answered, and the 27 checks of the session that need no finger passed there ([what the board proves](docs/verification.md#what-the-board-proves)) | A second board: one was read |
| Rejection and cancellation end a request without a signature | Key storage in hardware: today's keys are software keys |
| A request changed after its review is refused (proof of possession, approval bound to the exact bytes) | A real display and touch input: the layout and the tap recognition are tested on the host and drawn by `trusted-display`, but no panel has shown them |
| The firmware image boots under Renode, answers the card protocol over its console, approves only on a tap made on the page that is shown, and signs a digest, a certificate and a manifest, and its audit records form one chain (51 checks) | The panel, the touch controller, the SDRAM and USB, which Renode does not model |
| A device built without a PIN cannot sign: its image has no curve code in it, which the gate checks in the image's symbols | That the chip protects the key of a device built with one: its readout protection is not configured yet |
| The device parses requests strictly and applies its policy (names, key usage, kinds, time) | A secure channel to the card: PINs travel in plain text on the simulator's socket |
| Certificates, Nostr signatures and digest signatures verify with independent software (OpenSSL, libsecp256k1) | Tamper resistance, audit storage that cannot be rewritten (the chain in the records finds one changed, removed or reordered among those kept; it is not signed and nothing anchors its head, so a log cut short at its end verifies), any certification |
| `pkcs11-tool`, OpenSSL's PKCS#11 provider and `openssl ca` drive the key through standard PKCS#11 | That PKCS#11 can carry approval: it cannot, so that path is digest-only by design |
| A client written from the protocol documentation alone works (the Python demonstration) | Performance, concurrency at scale, behaviour with other vendors' middleware |

The gate is `./scripts/test.sh`: formatting, clippy, 149 Rust tests, 34 user
stories (304 steps), the STM32 target check, the demonstration, and a check
that the walkthrough pages match a fresh run.

## How it compares

| | Key leaves the host | Shows what it signs | Can refuse on the device | Standard HSM and CA tooling | Scope |
|---|---|---|---|---|---|
| **this project** (prototype) | yes, in the simulator | yes | yes | yes (PKCS#11, CLI), digest-only by design | CA, Nostr, firmware, digest |
| HSMs and smart-card HSMs (YubiHSM 2, SmartCard-HSM, Pico HSM) | yes | no | no, a PIN or a button at most | yes | anything, as digests |
| Hardware wallets (Specter-DIY, Keystone, Passport) | yes | yes | yes | no | mainly coins; a few sign Nostr |
| CA software with an HSM (step-ca, EJBCA, `openssl ca`) | yes | no | no | yes | certificates |
| Software tokens and signers (SoftHSM, Kryoptic, NIP-46 bunkers) | no | varies | varies | PKCS#11 or Nostr | as above |

The difference is the middle two columns together with the fifth: an HSM
protects the key, a wallet protects the owner, and this project tries to do
both for keys that PKI and HSM tooling already use. The price is that it
cannot be automated: a person has to be there. [docs/comparison.md](docs/comparison.md)
has the detail, with sources.

## Real-world uses

- **A certificate authority nobody can use without being watched.** The root
  key lives on the device; every certificate is shown before it exists. A
  compromised CA host can request a certificate for `attacker.example`, but
  cannot get it issued.
- **A Nostr identity that survives a compromised computer.** The key never
  leaves the device; the event is reviewed on it. A NIP-46 bridge would let
  untrusted clients ask from anywhere ([design](docs/nip46.md)).
- **Firmware releases with a real release step.** The device shows the
  target, version, image hash and rollback counter, not just a hash
  ([design](docs/firmware-signing.md)).
- **A place to learn how HSMs and CAs work.** Slots, PINs, tokens and
  mechanisms on a simulator, with the vocabulary of commercial tools mapped to
  standard ones ([docs/pkcs11.md](docs/pkcs11.md)).
- **A stand-in for an HSM in tests** of PKCS#11 clients or CA software, where
  every signature is reviewed and logged.

[docs/use-cases.md](docs/use-cases.md) describes each with its workflow and
its limits.

## Documentation

Start with the [walkthroughs](docs/stories/README.md): they are the stories
above as they actually ran. Then:

- **Understand the design:** [architecture](docs/architecture.md),
  [threat model](docs/threat-model.md), [the card protocol](docs/apdu.md).
- **Use it:** [the command line](docs/cli.md), [PKCS#11 and HSM tooling](docs/pkcs11.md),
  [Nostr](docs/nostr.md), [firmware signing](docs/firmware-signing.md).
- **Judge it:** [what is proven](docs/verification.md), [comparison with other
  projects](docs/comparison.md), [real-world uses](docs/use-cases.md),
  [security status](SECURITY.md).
- **Work on it:** [development guide](docs/development.md), [roadmap](docs/roadmap.md),
  [key storage options](docs/key-storage.md), [emulation and the board](docs/emulation.md).
- **Research:** [prior art](docs/prior-art.md), the
  [2026-12-19 survey](docs/research/2026-12-19-signer-prior-art.md), and the
  [original prototype reports](docs/history/).

[docs/README.md](docs/README.md) indexes everything.

## Repository layout

```
crates/trusted-core/      no_std terminal: interpreters, review, approval, audit
crates/trusted-backend/   the SignBackend contract; software, virtual and mock backends
crates/trusted-ca/        certificate authority: PKCS#10 request -> policy -> certificate
crates/trusted-nostr/     NIP-01 event parser, policy, BIP340 Schnorr signing
crates/trusted-firmware/  firmware-release manifest
crates/trusted-ui/        the view model: which screen the device shows
crates/trusted-display/   the trusted display: layout, drawing, touch
crates/trusted-card/      the card: state, APDU dispatcher, local actions
crates/trusted-client/    host client for the simulator's card surface and console
crates/trusted-sim/       the simulator: review screens, console, TCP card surface
crates/signer-cli/        host CLI: digest, nostr, ca, keys, status, audit verify
crates/trusted-pkcs11/    read-only PKCS#11 2.40 module (built on native-pkcs11)
crates/trusted-satochip/  optional Satochip Nostr APDU layer (secure-channel client pending)
crates/signer-stories/    user stories: Gherkin features that run the real tools
docs/stories/             walkthroughs rendered by the stories (generated, checked by CI)
scripts/test.sh           the gate
scripts/story-docs.sh     run the stories and refresh docs/stories/
scripts/trusted/          Python demonstration: an independent client of the protocol
firmware/                 the STM32F469 firmware: console, panel, touch; and its notes
```

## Roadmap

1. Run the firmware on the board: done once on 2026-12-20, without a
   finger (it boots, the touch controller answers, the finger-free checks
   pass). Next, a person's taps on the panel. Then USB CCID.
2. Keys in hardware on the STM32F469, behind a storage path that is
   independently reviewed.
3. A bootloader that verifies firmware manifests: image hash, rollback
   counter, signature.
4. A NIP-46 bridge so Nostr clients can use the device remotely; OpenPGP as
   another application.
5. Audit records that cannot be rewritten; a secure channel to the card.

[docs/roadmap.md](docs/roadmap.md) has the sequence and the reasons.

## Related projects

- [`specte-rs`](https://github.com/Amperstrand/specte-rs) is a Bitcoin wallet
  on the same STM32F469 platform with the same host-first test tiers. The
  signer is a separate application and shares no source with it.
- [`ccid-firmware-rs`](https://github.com/Amperstrand/ccid-firmware-rs) is
  where the signer was first prototyped; its CCID and Renode lanes are the
  reference for the hardware work.

## Provenance and license

This tree is a clean extraction of the trusted-HSM profile prototyped inside
`ccid-firmware-rs` at commit `f42d94e`. The original reports are kept under
[docs/history/](docs/history/); [docs/provenance.md](docs/provenance.md)
lists what was fixed since.

GPL-2.0-or-later. See [LICENSE](LICENSE). Third-party Rust dependencies are
Apache-2.0 or MIT.
