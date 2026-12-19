# Real-world uses

The signer is for keys that are important enough that a person should see
each use, and used often enough that walking to an air-gapped computer for
every one is a burden. Each use below describes the workflow, what the device
shows, what it stops, and what is still missing before it could be real. All
of them run today in the simulator; none has run on hardware.

## A certificate authority that cannot be used unwatched

**Who.** A lab, a small company, a club or a household that runs its own CA
for VPN peers, Wi-Fi devices, routers, internal services or code signing.

**Workflow.** The CA key is generated on the device and never leaves it. To
issue a certificate, an operator prepares a request and submits it:

```console
$ openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout router.key \
    -subj /CN=router-001.lab.invalid -addext subjectAltName=DNS:router-001.lab.invalid \
    -addext keyUsage=digitalSignature -outform DER -out router.csr
$ signer-cli ca issue --csr router.csr --out router.der --evidence-dir evidence
```

The device parses the request itself, checks the proof that the requester
holds the key, applies the issuance policy (allowed names, key usage, end
entity only, at most 30 days), builds the certificate, and shows it before
signing: issuer, subject, names, public key and fingerprint, validity, key
usage. The operator compares it with what was asked for and approves or
rejects on the device.

**What it stops.** A compromised CA host can still ask, but it cannot get a
certificate for a name outside the policy, and it cannot get anything at all
without a person seeing it. Malware that silently issues itself a certificate
for `vpn.example.com` fails at the display.

**Limits.** The policy is narrow on purpose (P-256 requests, one name suffix,
30 days). Throughput is one certificate per review. The key is a software key
in the simulator; the device, display and secure storage are still to be
built.

Walkthrough: [Issue a certificate](stories/issue-a-certificate.md).

## A Nostr identity that outlives a compromised computer

**Who.** Anyone whose Nostr key is their name, and who posts from computers
they do not fully trust.

**Workflow.** The Nostr key (secp256k1, BIP340 Schnorr) is the device's. An
unsigned event goes in:

```console
$ signer-cli nostr sign --event event.json --set-pubkey
```

The device parses the event, computes its ID, applies a device-owned policy
(which kinds, which tags, how long, how far from the device's clock), shows
kind, author, time, tags and content, and signs after approval. The host
broadcasts; it never learns the key.

**What it stops.** Stealing the computer does not steal the identity. A
client with a hidden "also post X" feature is caught at the display.

**Limits.** With the command line, the device must be attached to the
computer. Remote use over NIP-46 (Nostr Connect), where untrusted clients ask
a bunker that has the key, is designed but not built
([nip46.md](nip46.md)); the signer would be the thing that reviews and
approves inside such a bunker. Hardware-wallet users who only need Nostr may
prefer a wallet that already does it air-gapped (see
[comparison.md](comparison.md)).

Walkthrough: [Sign a Nostr event](stories/sign-a-nostr-event.md).

## Firmware releases with a real release step

**Who.** A team shipping firmware to devices in the field, for which a
signed release should never happen by accident.

**Workflow.** The build pipeline produces a manifest: target board, release
version, image length, image hash, and a rollback counter. The device parses
it and shows what it means (target, version, counter), not a hash, and signs
it after approval. The bootloader on the device verifies the manifest's
signature, the image hash and the counter.

**What it stops.** A release for the wrong target, a downgrade below the
rollback counter, or a release nobody looked at.

**Limits.** The application exists and is tested in the simulator and by the
Python demonstration. The bootloader half is not written, and the image hash
is computed by the host, so the person approves a hash of an image they must
have built themselves
([firmware-signing.md](firmware-signing.md)).

## An HSM for learning, teaching and testing

**Who.** Students and engineers who want to understand HSMs, PKCS#11 and
certificate authorities by using them, and developers who need something that
behaves like a token without buying one.

**Workflow.** The same CA key is a read-only PKCS#11 token:

```console
$ pkcs11-tool --module libtrusted_pkcs11.so --show-info --list-slots --list-mechanisms
$ pkcs11-tool --module libtrusted_pkcs11.so --list-objects --login --pin 123456
$ openssl pkey -provider pkcs11 -in 'pkcs11:id=%01;type=private' -noout -text
```

`openssl ca` issues certificates with it. The vocabulary of commercial HSM
tooling maps onto these commands
([pkcs11.md](pkcs11.md#ecosystem-and-thales-mapping)). Because every
signature is reviewed and logged, the simulator is also a test double with an
audit trail: a test can assert that a client made exactly one signing
operation, which the walkthroughs do.

**What it teaches.** Why a token returns a raw `r || s` pair and who converts
it; why a PKCS#11 URI writes `%01` and not `01`; why no HSM can show you a
certificate; and what "digest only" means once a device exists that can show
more.

**Limits.** It is read-only, P-256 only, with no key generation, wrap or
backup, and it approves automatically because PKCS#11 has no approval step.

Walkthrough: [Use standard HSM tooling](stories/use-standard-hsm-tooling.md).

## Two people for the most important keys

**Who.** Anywhere a single operator should not be able to use a key alone.

**Workflow.** One person prepares and submits requests from the host. Another
holds the device, reads each review on its display, and approves or rejects.
The device's audit log records every approval and refusal, and each command
can keep its audit trail with `--evidence-dir`.

**What it stops.** A key used by one person acting alone, or by one person
without another seeing what was signed.

**Limits.** This is a practice the device makes possible, not a feature it
enforces: nothing yet stops the same person from doing both roles. The audit
log is a plain file on the host in the simulator; on hardware it would live on
the device and should be signed.

## What it is not for

- **Automated issuance at scale.** A person must read every request. Use an
  ACME CA with an HSM for that.
- **High-volume signing.** Reviewing each request takes seconds.
- **Anything that needs certification today.** No part of this has been
  evaluated.
- **Production use, yet.** The keys are not in hardware. See
  [SECURITY.md](../SECURITY.md).
