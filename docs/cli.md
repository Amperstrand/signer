# signer-cli

`signer-cli` is the host-side command line for the signer. It acts as the
untrusted host: it starts `trusted-sim`, sends profile APDUs over TCP, prints
the review, approves through the simulator console, and verifies the result
independently before printing it.

> The simulator console is the stand-in for the trusted display and touch
> screen. On hardware, approval is a local device event; a host CLI cannot
> approve. In the simulator the CLI approves, so **every command that can
> sign does sign**.

Every command here has a walkthrough that shows its real output:
[the stories](stories/README.md).

## Build

```bash
cargo build -p trusted-sim -p signer-cli
```

## Keeping evidence

Every command accepts `--evidence-dir DIR`. Before the simulator stops, the
CLI copies into `DIR` what the run left behind:

| File | Content |
|---|---|
| `audit.jsonl` | the device audit log: one record per PIN check, session, approval, refusal and signature; empty if the run stopped before reaching the device |
| `audit.head` | the head tag of `audit.jsonl` as kept, and a line break; zero for an empty log. It is what `audit verify --expect-head` holds the log to ([Holding a log to its head tag](#holding-a-log-to-its-head-tag)) |
| `ca_root.pem`, `ca_root.der` | the simulator CA's root certificate |
| `ca_pubkey.hex` | the CA public key, uncompressed point |

Commands that print JSON add `"evidence_dir"` to their output. The audit log
is the proof of what happened: a signature is one `"op":"sign"` record with
one `"op":"approve"` record before it, and a refusal is a `"decision":"reject…"`
record with no signature. Each record carries the hash of the one before it,
so the log can be checked for changes later
([Checking an audit log](#checking-an-audit-log)).

```console
$ target/debug/signer-cli digest --hash <64 hex digits> --evidence-dir evidence
…the review, then the signature…
$ grep -c '"op":"sign"' evidence/audit.jsonl
1
```

The CLI never writes a private key.

## Digest

```bash
target/debug/signer-cli digest \
  --hash 0000000000000000000000000000000000000000000000000000000000000001 \
  --json
```

This is the HSM operation: the explicit digest application (`P1=02`, `P2=02`)
with the simulator's P-256 key. The review says **DIGEST ONLY - the terminal
has NOT seen any content**, and it means it: the device has been given a
hash, not a document. The JSON output holds `hash`, the raw `r||s`
`signature`, `ca_pubkey`, `verified`, and the `review` fields.

The signature is 64 bytes, `r || s`. X.509 wants DER; convert it with
OpenSSL's ASN.1 template as [the digest story](stories/sign-a-digest.md)
does.

Walkthrough: [Sign a digest](stories/sign-a-digest.md).

## Nostr

```bash
# the device's x-only public key, as hex and as npub
target/debug/signer-cli nostr pubkey --json

# sign an unsigned NIP-01 event; the event must not contain id or sig
target/debug/signer-cli nostr sign \
  --event unsigned-event.json \
  --set-pubkey \
  --json > signed-event.json

# start the simulator with a device-owned policy file
target/debug/signer-cli nostr sign \
  --event unsigned-event.json --set-pubkey \
  --policy config/nostr-policy.json --json

# check a signed event without contacting a device or a relay
target/debug/signer-cli nostr verify --event signed-event.json --json
```

`--set-pubkey` replaces the event's `pubkey` with the device key. Without it,
the event must already name the device key, and the device checks it again.
The event JSON must contain exactly `pubkey`, `created_at`, `kind`, `tags`,
and `content`. The device computes the event ID, applies the policy (by
default: kind 1, `created_at` within 300 seconds of the device clock, tags
from a short list, at most 512 bytes of content), and shows kind, author,
time, tags, content and the event ID before signing. The JSON output holds the
signed `event`, `event_id`, `pubkey`, `npub`, `note`, `signature`, `verified`,
and `review`.

Walkthrough: [Sign a Nostr event](stories/sign-a-nostr-event.md).

## Certificate issuance

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout device.key -subj /CN=router-001.lab.invalid \
  -addext subjectAltName=DNS:router-001.lab.invalid \
  -addext keyUsage=digitalSignature -outform DER -out device.csr
target/debug/signer-cli ca issue --csr device.csr --out device.der \
  --evidence-dir evidence --json
openssl x509 -inform DER -in device.der -out device.pem
openssl verify -CAfile evidence/ca_root.pem device.pem
```

The request must be DER PKCS#10, and the issuance policy is narrow on
purpose. The device accepts a request only if it has:

- an EC P-256 public key, signed with ecdsa-with-SHA256;
- a subject CN and DNS names ending in `.lab.invalid`;
- a key usage of digitalSignature, and no basic constraints beyond an
  end-entity certificate;
- nothing else: unknown extensions are rejected, never dropped.

It then builds the certificate itself, valid for at most 30 days. The review
shows the issuer, subject, names, public key, key fingerprint, validity and
key usage. The JSON output holds `certificate_der`, `certificate_len`,
`ca_root` (PEM) and `review`.

Walkthrough: [Issue a certificate](stories/issue-a-certificate.md).

## Checking an audit log

```bash
target/debug/signer-cli audit verify evidence/audit.jsonl
target/debug/signer-cli audit verify --json evidence/audit.jsonl
target/debug/signer-cli audit verify --expect-head "$(cat evidence/audit.head)" evidence/audit.jsonl
```

Each record of the device's audit log carries the tag of the record before
it, so a log can be checked without the device: this command starts no
simulator. It recomputes the chain from the lines and prints the head tag;
or the first line that does not follow from the one before it, and exits 1.

```console
$ target/debug/signer-cli audit verify evidence/audit.jsonl
audit chain OK (7 records)
head tag: <64 hex digits>
$ sed -i '5s/"approved"/"overruled"/' evidence/audit.jsonl
$ target/debug/signer-cli audit verify evidence/audit.jsonl
signer-cli: evidence/audit.jsonl: line 6 of 7 does not follow from line 5: a record was changed, removed or reordered there or before it
```

It finds a record changed, removed or reordered among the lines it is given,
and a line that is not a record as the device writes one: its fifteen
fields in their order, each a number, a string or `null`, and last the
tag. The first record of a log is the key's (`op` `keygen`): it names the
generator the key was made from, how many times that generator had been
reset, and that the continuous test passed. A line
that only ends as a record is not one. It does not find a
log cut short at its end, nor one rewritten from its first line: both
verify, to another head tag. For those there is the head tag, as
[`--expect-head`](#holding-a-log-to-its-head-tag) names it.

The JSON output holds `verified`, `records` and `head_tag`, and
`expected_head` with `--expect-head`. Walkthrough:
[Verify the audit log](stories/verify-the-audit-log.md).

## Holding a log to its head tag

```bash
target/debug/signer-cli audit verify --expect-head <64 hex digits> evidence/audit.jsonl
```

The head tag is a contract, not a convention. An auditor keeps it when a
log is taken ([Taking a log](#taking-a-log)); this command holds a log to
it. The chain is checked first, and named if it breaks. Then a log whose
chain verifies, but to another head tag than the one expected, is refused
with exit 1, and both tags are shown:

```console
$ head=$(target/debug/signer-cli audit verify evidence/audit.jsonl | sed -n 's/^head tag: //p')
$ sed -i '$d' evidence/audit.jsonl
$ target/debug/signer-cli audit verify evidence/audit.jsonl
audit chain OK (5 records)
head tag: <64 hex digits>
$ target/debug/signer-cli audit verify --expect-head "$head" evidence/audit.jsonl
signer-cli: evidence/audit.jsonl: 5 records verify among themselves, but to another head tag than the one expected: the log is cut short at its end, its last record was changed, or it was rewritten from its first line
  head tag: <64 hex digits>
  expected: <64 hex digits>
```

The first line is the auditor keeping the tag, from the command's own output
while the log was whole. That is the gap the chain alone leaves: a log cut
short at its end, cut to nothing, or with its last record changed verifies
on its own. A log that is the one expected says so (`head tag is the one
expected`). The tag is read as thirty-two bytes, so its case does not
matter; anything that is not sixty-four hexadecimal digits is refused
before the log is checked.

What this does not prove: the tag is only as good as where it was kept. It
must come from somewhere a rewrite of the log cannot reach, such as an
auditor's own record or the output of the command that took the log. The
`audit.head` written beside an export is convenience, not that record:
whatever can cut `audit.jsonl` can rewrite `audit.head`. A log rewritten
whole, from its first line, verifies against itself and against any tag
taken from it. The head still has no home on the device
([threat-model.md](threat-model.md#4-explicit-gaps)).

## Taking a log

```bash
target/debug/signer-cli audit export --out taken-2026-12-30 evidence/audit.jsonl
target/debug/signer-cli audit export --json --out taken-2026-12-30 evidence/audit.jsonl
```

`audit export` gives an auditor the records and the head tag from one
command, for a log already on disk: one a simulator started by hand keeps
([One identity across commands](#one-identity-across-commands)), or the
`audit.jsonl` of an evidence directory. It starts no simulator. It checks
the chain first: a log that does not verify is not exported, nothing is
written, and the message is the one `audit verify` gives. A log that
verifies is written into `DIR`:

| File | Content |
|---|---|
| `audit.jsonl` | the log, byte for byte as it was read: never written again from its lines |
| `audit.head` | the head tag of exactly those lines, and a line break |

The head tag is printed too. An export does not replace an earlier one: if
either file is in `DIR` already, the command exits 1 and says so. The tag
is a file beside the log and not a last line of it, since whatever could cut
the log could rewrite a line in it; and beside is still not out of band
([above](#holding-a-log-to-its-head-tag)). Keep the tag the command prints,
and hold the log to it later:

```bash
target/debug/signer-cli audit verify --expect-head <the tag kept> taken-2026-12-30/audit.jsonl
```

The JSON output holds `verified`, `records`, `head_tag`, and the paths
`log` and `head`. Walkthrough:
[Verify the audit log](stories/verify-the-audit-log.md).

## Keys and status

```bash
target/debug/signer-cli keys --json     # key id, label, algorithm, origin, capabilities
target/debug/signer-cli status --json   # the console state and the card status word
```

The simulator holds two keys: the P-256 CA key (id 1) and the secp256k1
Nostr key (id 2). Walkthrough: [Inspect the signer](stories/inspect-the-signer.md).

## One identity across commands

Each command starts its own simulator, so each gets a new key. To keep one
identity, start the simulator yourself and talk to it directly. Through
PKCS#11, point the module at the running simulator
([pkcs11.md](pkcs11.md#running-modes)):

```bash
target/debug/trusted-sim --card-port 7432 --fixtures /tmp/signer/fixtures \
  --audit /tmp/signer/audit.jsonl --auto-approve &
export SIGNER_SIM_PORT=7432 SIGNER_SIM_FIXTURES=/tmp/signer/fixtures
pkcs11-tool --module target/debug/libtrusted_pkcs11.so --list-slots
```

`signer-cli` itself has no option to attach to a running simulator: its
approval goes through the console, which belongs to the process that started
the simulator.

Each run needs its own `--audit` file. A log is one device's, from its first
record, and each run makes a new device: the simulator refuses a path that
already holds records, rather than append one chain to another.

## Security notes

- The CLI is untrusted. It cannot approve on hardware; in the simulator it
  sends the console's `approve` command, which is the simulator's way of
  pressing the button.
- The device parses the request, builds the bytes to sign, and enforces
  `pubkey == device key` and the Nostr or issuance policy. A host cannot
  widen a policy over APDU.
- `--policy` is a simulator convenience for loading a device-owned policy at
  boot. It is not a runtime policy-change instruction.
- The simulator uses software keys; this is not a hardware-backed signer.
- The CLI checks each signature with libsecp256k1 (Nostr) or p256 (digest)
  before printing it. That is a convenience, not the proof: the stories
  verify with OpenSSL and libsecp256k1 outside the CLI.
