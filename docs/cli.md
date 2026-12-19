# signer-cli

`signer-cli` is the host-side product path for the simulator. It acts as the
untrusted host: it starts `trusted-sim`, sends profile APDUs over TCP, prints
the review, approves through the simulator console, and verifies the result
independently before printing it.

> The simulator console is the stand-in for the trusted display/touch UI. On
> hardware, approval is a local device event; a host CLI cannot approve.

## Build

```bash
cargo build -p trusted-sim -p signer-cli
```

## Nostr

```bash
# device x-only pubkey (hex)
target/debug/signer-cli nostr pubkey --json

# sign an unsigned NIP-01 event; the event must not contain id or sig
target/debug/signer-cli nostr sign \
  --event unsigned-event.json \
  --set-pubkey \
  --json > signed-event.json

# use a device-owned policy file for the simulator
target/debug/signer-cli nostr sign \
  --event unsigned-event.json --set-pubkey \
  --policy config/nostr-policy.json --json
```

`--set-pubkey` replaces the event's `pubkey` with the simulator key. Without
it, the event pubkey must already equal the device key; the device enforces
this again. The output includes the signed event, `event_id`, `pubkey`, `npub`, `note`,
`signature`, `verified`, and the review fields shown before approval.

The event JSON must contain exactly `pubkey`, `created_at`, `kind`, `tags`,
and `content`. `id` and `sig` are rejected. The device computes the event ID
and applies the policy; the CLI only composes and transports the event.

## Keys

```bash
target/debug/signer-cli keys --json
```

Prints the backend descriptors (key id, label, algorithm, origin,
capabilities). In the simulator this shows the P-256 CA key (id 1) and the
secp256k1 Nostr key (id 2).

## Nostr verify

```bash
target/debug/signer-cli nostr verify --event signed-event.json --json
```

Checks the event ID against the unsigned fields and verifies the BIP340
signature with the event pubkey. It does not contact a relay or a device.

## CA issuance

```bash
target/debug/signer-cli ca issue --csr request.csr --out cert.der --json
```

The CSR must be DER PKCS#10. The CLI starts the simulator, submits the CSR,
prints the review, approves through the console, writes the DER certificate,
and returns the CA root PEM in the JSON (`ca_root`). Convert with
`openssl x509 -inform DER -in cert.der -out cert.pem` and verify with
`openssl verify -CAfile ca_root.pem cert.pem`. `./scripts/e2e-ca.sh` does
this end to end.

## Digest / HSM

```bash
target/debug/signer-cli digest \
  --hash 0000000000000000000000000000000000000000000000000000000000000001 \
  --json
```

This uses the explicit digest application (`P1=02`, `P2=02`) and the
simulator's P-256 key. The output includes the raw `r||s` signature, the CA
public key, and a host-side P-256 verification result.

## Status

```bash
target/debug/signer-cli status --json
```

## End-to-end test

```bash
./scripts/e2e-nostr.sh
```

This signs a Nostr event and a digest, then independently verifies the NIP-01
event ID, BIP340 Schnorr signature, review content, and P-256 digest
signature. It is part of `scripts/test.sh` and CI.

## Security notes

- The CLI is untrusted. It cannot approve; it can only print the review and
  send the local simulator console command.
- The device recomputes the event ID and enforces `pubkey == device key` and
  the Nostr policy. A host cannot widen the policy over APDU.
- The simulator uses software keys; this is not a hardware-backed signer.
- `--policy` is a simulator convenience for loading a device-owned policy at
  boot. It is not a runtime policy-change APDU.
