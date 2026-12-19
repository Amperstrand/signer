# Nostr event signing

Status: **host application implemented** in `trusted-nostr`; the optional
Satochip backend is a separate adapter (see §6). The simulator uses a
software secp256k1 key; hardware-backed Nostr keys are not implemented yet.

## What the device signs

The host sends an unsigned NIP-01 event:

```json
{
  "pubkey": "<64 lowercase hex chars, x-only>",
  "created_at": 1734567890,
  "kind": 1,
  "tags": [["t", "signer"], ["client", "signer-demo"]],
  "content": "Hello from the trusted signer"
}
```

The object must contain exactly those five fields. `id` and `sig` are
rejected: the device computes the event ID and produces the signature, so
the host cannot supply either.

On the device:

1. Parse the JSON strictly with bounded allocations.
2. Require `pubkey` to equal the device's x-only Nostr public key.
3. Apply the device policy (`NostrPolicy`).
4. Compute the NIP-01 event ID:
   `SHA256(JSON.serialize([0, pubkey, created_at, kind, tags, content]))`
   with no whitespace.
5. Build a review with kind, author, created_at, every tag, the full content
   in 64-character chunks, the event ID, and the policy name.
6. After local approval, sign the 32-byte event ID with BIP340 Schnorr over
   secp256k1.
7. Return the 64-byte `R || s` signature; the host hex-encodes it, adds `id`
   and `sig`, and broadcasts to relays of its choice.

The device never chooses relays and never broadcasts. Relay selection is
outside the review, and the review says so.

## Policy

`NostrPolicy` is device configuration. It is not supplied by the host and
cannot be widened over the APDU surface in this prototype. A policy change is
a firmware/configuration change. The policy can be loaded from a JSON file at
boot (`NostrPolicy::from_json`; see `config/nostr-policy.json`), and unknown
fields are rejected. The simulator accepts `--nostr-policy <file>`; firmware
would load the same document from protected configuration.

| field | default | meaning |
|---|---|---|
| `allowed_kinds` | `[1]` | event kinds the device will sign |
| `allowed_tags` | `e,p,t,client` | tag names allowed |
| `max_content_bytes` | 512 | content bound |
| `max_tags` | 8 | tag count bound |
| `max_tag_bytes` | 64 | total bytes per tag |
| `created_at_skew_secs` | 300 | how far from the trusted clock |
| `require_client_tag` | false | require a `client` tag |
| `deny_delegation` | true | refuse NIP-26 `delegation` tags |

The policy rejects unknown kinds, unknown tags, oversized content/tags,
future/past timestamps outside the skew, and delegation by default. It
displays every tag and the full content, so `Coverage::FullContent` is
honest; long content is split into review fields rather than truncated.
Content and tags containing C0/C1 control characters (except tab, newline,
carriage return) or Unicode bidi controls are rejected, so the review screen
cannot be made to lie about what is signed.

## Why not the `rust-nostr` crate directly?

Research notes (2026-12-19):

- [`rust-nostr/nostr`](https://github.com/rust-nostr/nostr) supports `no_std`
  with `alloc`, has an embedded example, and implements NIP-01 event IDs and
  Schnorr signatures. Its embedded README warns that libsecp256k1 context
  initialization wants a minimum heap around **256 KiB**. The STM32F469 has
  320 KiB of SRAM, so that is possible but tight once the LCD, USB, and
  terminal buffers are added.
- The crate also pulls a large NIP surface. This project only needs the NIP-01
  event shape and BIP340 signing, so `trusted-nostr` uses:
  - `serde_json` with `alloc` (no_std-compatible) for strict JSON parsing and
    compact canonical serialization;
  - `sha2` for the event ID;
  - the `secp256k1` crate (0.33.1, CC0-1.0) for the host software backend.
- This keeps the no_std application small and auditable; the trade-off is
  that we own the event parser and must test it against independent vectors
  (the sample event ID in `event.rs` is checked against the Python `nostr`
  package).

## Satochip path (optional hardware key)

Satochip v0.14-0.2 and later support **Nostr Schnorr without key tweaking**.
The relevant applet commands are:

- `TaprootTweakPrivateKey` (INS `0x7C`), P1 = key number or `0xFF` for the
  last BIP32-derived key, P2 = `0x01` (`TAPROOT_BYPASS_TWEAK`) for Nostr.
  This stages the untweaked private key and returns the uncompressed public
  key with an authentikey signature. It requires `feature_nostr_policy` to be
  enabled.
- `SignSchnorrHash` (INS `0x7B`), P1 = `0x00`, data = 32-byte hash. It returns
  the 64-byte BIP340 signature. It requires `feature_schnorr_policy` to be
  enabled and a key staged by the previous command.
- The device's x-only Nostr pubkey is the x coordinate of the staged public
  key (or of `get_extended_key(path, for_signing=true)`), not an ECDSA
  compressed point.

`specte-rs` already has a Satochip client (`rust/satochip`, local branch
`pr-gate-474` at `/home/ubuntu/specte-virt/specte-rs`) with secure channel,
PIN, BIP32, authentikey pinning, and ECDSA `sign_hash`, but it does not
expose the Schnorr commands. A second MIT client exists at
`/storage/src/specter-javacard/tests/host/satochip-client`; it does not
verify the authentikey signature, so use it only with that check added. The
intended integration is:

1. Add `sign_schnorr_hash` and `taproot_bypass` to that client (or a trimmed
   Nostr-only client), reusing its channel and PIN logic.
2. Implement `SignBackend` for a `SatochipNostrBackend`:
   `public_key` returns the x-only key, `sign_schnorr` stages the path and
   signs the event ID, and `auth_state`/`verify_pin` delegate to the card.
3. Use a dedicated BIP32 path (for example a NIP-06-style account path) so the
   Nostr key is not the CA key. On applet versions before v0.16-0.1,
   `SignSchnorrHash` destroys the staged key; re-stage before every signature
   or refuse Schnorr below v0.16. On v0.16 the derived/staged keys are
   transient, so derive, stage, and sign in one session.

The applet's feature policy must allow `nostr` (and `schnorr`); a card with
2FA enabled is out of scope for this prototype. The card's authentikey should
be pinned so a swapped card is refused before the PIN is sent.

`trusted-satochip` contains the Nostr APDU layer (`bypass_tweak_apdu`,
`sign_schnorr_apdu`, response parsers) and a `SatochipNostrBackend` that
routes `SignBackend` calls through the `SatochipNostrCard` trait. A mock
card tests the routing and signature verification. The missing piece is the
real card adapter: the secure-channel/PIN/BIP32 client (best added to
`specte-rs`'s `rust/satochip`, branch `pr-gate-474`) implementing that trait. The exact commands
and client sketch are in [satochip-nostr.md](satochip-nostr.md).

## Sources

- NIP-01: <https://github.com/nostr-protocol/nips/blob/master/01.md>
- rust-nostr: <https://github.com/rust-nostr/nostr> — no_std support and the
  embedded example; the embedded README's 256 KiB heap note.
- `nostr` crate: <https://crates.io/crates/nostr>
- `secp256k1` crate: <https://docs.rs/secp256k1/0.33.1> — BIP340 Schnorr and
  the host software backend.
- Satochip v0.14-0.2 release notes:
  <https://github.com/Toporin/SatochipApplet/releases> — Schnorr for Nostr
  without key tweaking.
- pysatochip `SignSchnorrHash` and `TaprootTweakPrivateKey`:
  <https://github.com/Toporin/pysatochip>
- The Python `nostr` package was used to independently check the sample
  event ID in `event.rs`.

## Host CLI

`signer-cli nostr sign --event <unsigned.json> --set-pubkey --json` starts
`trusted-sim`, prints the review fields, approves through the simulator
console (the stand-in for the trusted UI), signs the event, verifies the
BIP340 signature, and prints the signed event plus `event_id`, `pubkey`,
`signature`, `verified`, and the review fields. `--policy` loads a
device-owned `NostrPolicy` for the simulator.

This is a host/simulator product path, not a hardware approval path: on a
real device the approval would be the LCD/touch event, not the CLI. The
next product layer is a keyless NIP-46 bridge; see
[nip46.md](nip46.md).

## Tests

- `trusted-nostr`: event parsing/ID, malformed input, policy matrix,
  pubkey binding, Schnorr sign/verify, PIN lockout.
- `trusted-sim`: full Nostr APDU flow, signature verified with the backend,
  policy rejection before approval.
- `trusted-satochip`: APDU shapes, bypass response parsing, and backend
  routing to a mock card (the real card adapter is still pending).
- Demo: builds an event, signs it, verifies the BIP340 signature with the
  Python `secp256k1` package, and checks a disallowed kind is rejected.
- [User story](stories/sign-a-nostr-event.md): `signer-cli nostr sign`
  against the simulator; the event ID is recomputed and the BIP340 signature
  verified with libsecp256k1, `npub` and `note` are decoded, `nak` checks the
  event when installed, and three refusals (another key, a disallowed kind, a
  stale timestamp) leave nothing signed. The
  [review story](stories/review-before-signing.md) shows the device's screen
  for a Nostr event.
