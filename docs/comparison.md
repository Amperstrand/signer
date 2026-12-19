# How the signer compares

Four questions tell most of what you need to know about any device or
software that holds a signing key:

1. **Can the key leave?** Is the private key reachable from the computer that
   asks for signatures?
2. **Does it show what it signs?** Can a person see the content on a surface
   the computer does not control?
3. **Can you refuse?** Is there a way to say no on the device itself, and is
   the host locked out of saying yes?
4. **Do your tools reach it?** Does the software you already run know how to
   use it?

This page compares the main families on those questions. The short version:
HSMs answer the first and last question, hardware wallets the middle two, and
this project is an attempt to answer all four for the keys that PKI and HSM
tooling use. Facts about other projects come from their own documentation and
from the sources listed at the end, read on 2026-12-19.

## At a glance

| Family | Key leaves the host? | Shows what it signs? | Refuse on the device? | Standard tooling? | Typical scope |
|---|---|---|---|---|---|
| Network and appliance HSMs (Thales Luna, Utimaco, Entrust nShield, cloud HSMs) | no | no | no | PKCS#11, vendor APIs | any digest; throughput and certification |
| USB and card HSMs (YubiHSM 2, SmartCard-HSM and Nitrokey HSM, Pico HSM) | no | no | a button for presence, at most | PKCS#11 | any digest |
| Software tokens (SoftHSMv2, Kryoptic) | **yes**, in software | no | no | PKCS#11 | development, testing |
| CA software with an HSM (step-ca, EJBCA, `openssl ca`) | no, if an HSM is used | no | no | ACME, EST, PKCS#11 | certificates, at scale |
| Hardware wallets (Specter-DIY, Keystone, Passport) | no | yes | yes | their own apps | mainly coins; some Nostr |
| Software Nostr signers (NIP-07 extensions, NIP-46 bunkers) | **yes**, on a phone or in a browser | yes, on that screen | yes | Nostr protocols | Nostr |
| **This project** | no (simulated; hardware pending) | yes | yes | PKCS#11, a CLI, the card protocol | certificates, Nostr, firmware, digests |

## HSMs: the key is safe, the owner is not consulted

An HSM's job is that the key never leaves it. What gets signed is decided by
whoever is allowed to ask. The YubiHSM 2 makes this concrete: it has no
display, so, in one operator's words, "if malware has control of your machine
while you're authenticated to the HSM, it can request signatures for arbitrary
transactions. The HSM will sign whatever digest it's given" (Sullivan, 2026).
SmartCard-HSM, which is also what a Nitrokey HSM contains, is a secure element
on a card with device attestation and a secure channel, and likewise has no
screen.

The Pico HSM is the closest in spirit to a small, personal HSM: it turns a
Raspberry Pi Pico into a SmartCard-HSM-compatible token with a PKCS#11
interface. It offers a "press-to-confirm" button so that a private-key
operation waits for a touch. That establishes that a person is present, not
that the person knows what is being signed; its documentation is candid that
"a compromised host can still drive authorized operations".

Enterprise HSMs add access controls (partitions, roles, key attributes) that
decide *who may ask* and *what a key may be used for*. None of them show a
certificate before issuing it.

**Where this project stands.** Its PKCS#11 module behaves like these: it has
no approval step and signs digests. That is why the device labels that path
DIGEST ONLY. The difference is the other door: the applications that go
through the review.

## Hardware wallets: review and refusal, for coins

Hardware wallets solved the display problem for Bitcoin. The Specter-DIY runs
on the same board this project targets, the STM32F469 discovery board with a
4-inch touchscreen, reviews transactions on it, communicates by QR code so it
never touches a network, and verifies signed firmware in its bootloader. Its
review is thorough (inputs, outputs, fee, change detection), and it is
Bitcoin-only.

For Nostr there are devices with the same character. Keystone's wallet signs
Nostr events over an air-gapped QR link, with the event shown on the device.
Foundation's Passport has a Nostr signer application that shows the origin,
the key, the event kind and tags, and a content preview before returning a
signature, with narrow auto-sign rules the owner can configure. On the
do-it-yourself side, `nsec-remote-signer` is an ESP32-S3 with a touchscreen
that acts as a NIP-46 remote signer and asks for approval on each request.

**Where this project stands.** It takes the same position on the middle two
questions, and differs in scope and connection. It signs certificates and
firmware as well as Nostr events, it speaks PKCS#11 and a card protocol
instead of QR codes, and it is therefore connected to the host by USB. That
connection is what lets standard tools use the key; it is also attack surface
that an air-gapped wallet does not have.

## CA software with an HSM: built to be automatic

step-ca can keep its CA keys in a PKCS#11 HSM (in a CGO build), on a YubiKey,
in a cloud KMS or in a TPM, and issues certificates over ACME without a person
in the loop. EJBCA connects to HSMs through PKCS#11 and vendor REST APIs, and
NetHSM is one of them. HSMs for this market range from an $80 USB token to a
rack-mounted appliance costing tens of thousands of dollars (Smallstep, 2024).

These systems scale because nobody has to read a certificate. Their security
is the sum of the CA software's policy and the HSM's access controls. If the
CA software is tricked into issuing a certificate, the HSM signs it.

**Where this project stands.** It is the opposite trade: every certificate is
read by a person, so it cannot be automatic. It suits a small CA whose
certificates are important and few (a root or intermediate, device identities
for a lab, code-signing keys), not a public ACME service.

## Software signers: convenient, and on the computer

SoftHSMv2 and Kryoptic are PKCS#11 tokens implemented in software: fine for
development and testing, and the reference behaviour this project's module was
checked against. NIP-07 browser extensions and NIP-46 "bunkers" hold a Nostr
key in a browser or on a phone. All of them put the key on a general-purpose
computer, which is the risk the other families exist to remove.

## What is different here, and what is missing

What no other row in the table combines:

- content-aware review with refusal on the device, for certificates and
  firmware as well as Nostr;
- a host that has no way to approve, not even an instruction;
- a standard interface (PKCS#11) to the same key, honestly labelled as the
  digest-only operation it is;
- one device for several kinds of signing, each with its own interpreter and
  policy;
- behaviour you can read: every claim on the front page is a story that ran.

What it lacks against every other row:

- **Keys in hardware.** The keys are software keys in a simulator today.
- **A real device.** The board has only blinked; display, touch and USB are
  not integrated.
- **Assurance.** No audit, no certification, no secure element, no tamper
  resistance, no secure channel.
- **HSM features.** Key generation on the device, backup and wrap, RSA and
  AES, performance.
- **Maturity.** It is a prototype by one author; the others are products with
  years of field use.

## Sources

Read on 2026-12-19.

- Pico HSM: [README](https://github.com/polhenaretes/pico-hsm) (press-to-confirm,
  licences, supported boards) and [Pico Keys documentation](https://docs.picokeys.com/picohsm/)
  ("a compromised host can still drive authorized operations").
- SmartCard-HSM: [features](https://www.smartcard-hsm.com/features.html) and the
  [OpenSC wiki](https://github.com/OpenSC/OpenSC/wiki/SmartCardHSM).
- YubiHSM 2: Charles Sullivan, [Building a hardware Bitcoin wallet with a YubiHSM 2](https://charles.dev/blog/yubihsm-bitcoin-wallet)
  (2026-02-24).
- Specter-DIY: [security model](https://docs.specter.solutions/diy/security-model)
  and [project page](https://specter.solutions/hardware).
- Keystone: [transaction workflow](https://keystone3.com/en/docs/gen2/sending-cryptocurrency/);
  Nostr and Passport signers: [Remote Signing (NIP-46 and friends)](https://ungovernable.tech/kb/remote-signing/)
  (2026-04-26) and [Nostr Event Signer, built for Passport](https://foundation.xyz/app-showcase/nostr-signer).
- `nsec-remote-signer`: [lnbits/nsec-remote-signer](https://github.com/lnbits/nsec-remote-signer).
- NIP-46: [nips/46.md](https://github.com/nostr-protocol/nips/blob/master/46.md).
- step-ca: [Cryptographic Protection](https://smallstep.com/docs/step-ca/cryptographic-protection/)
  (2026-02-03) and [How to use step-ca with HSMs](https://smallstep.com/blog/step-ca-supports-pkcs-11-cloudhsm/)
  (2024-05-20).
- EJBCA: [Hardware Security Modules (HSM)](https://docs.keyfactor.com/ejbca/latest/hardware-security-modules-hsm);
  NetHSM: [EJBCA](https://docs.nitrokey.com/en/nethsm/compatible/ejbca).
- SoftHSMv2: [opendnssec/SoftHSMv2](https://github.com/opendnssec/SoftHSMv2);
  Kryoptic: [latchset/kryoptic](https://github.com/latchset/kryoptic).

The project's own library and prior-art survey, with more detail on
smart-card HSMs, JavaCard applets and where hashing happens in PKCS#11, is in
[prior-art.md](prior-art.md) and the
[2026-12-19 research notes](research/2026-12-19-signer-prior-art.md).
