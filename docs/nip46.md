# NIP-46 remote signer bridge (design note)

Status: **not implemented**. The local `signer-cli` is the product path today.
NIP-46 is how Nostr clients (and NIP-07 browser extensions backed by a
remote signer) would use the trusted device without holding the key.

## Shape

```
Nostr client / NIP-07 extension
  │  NIP-46 over relays
  ▼
host bridge (keyless daemon; e.g. Heartwood-like)
  │  profile APDUs / serial / USB
  ▼
trusted signer (STM32F469 + LCD/touch approval)
  │  SignBackend
  ▼
Satochip / secure element / software key
```

The bridge holds **no private key** and **cannot approve**. It translates
NIP-46 requests into the same profile APDU sessions used by `signer-cli`.
The device runs the Nostr policy and shows the event review; approval is a
local touch/LCD event. The bridge only relays the signature back.

## NIP-46 commands to support

- `connect` / `create_account` (if key generation is added)
- `get_public_key`
- `sign_event` — the important one
- `nip04_encrypt` / `nip04_decrypt`
- `nip44_encrypt` / `nip44_decrypt`

`sign_event` must be a **content-aware** operation: the bridge sends the
unsigned event JSON to the device, the device computes the event ID and
applies the policy, and the user approves the displayed event. The bridge
never receives a raw private key or an approval capability.

## Security requirements

- The bridge must not be able to widen the Nostr policy; policy is device
  configuration loaded at boot.
- The bridge must not be able to sign a digest-only request as if it were a
  Nostr event. Keep the digest path separate and labeled.
- Pairing/relay authentication is required: a malicious relay must not be
  able to inject a `sign_event` request. NIP-46 uses a client secret and
  encrypted command/response events; verify the client pubkey and session.
- Rate-limit and bound requests; a relay flood must not exhaust the device.
- Log only fingerprints and decisions, never event content or keys.
- The device should display the full event (or a bounded, explicit preview)
  and the policy name; the bridge must not be able to hide fields.

## Libraries / prior art

- `rust-nostr/nostr` `nip46` feature: NIP-46 message types and encryption;
  host-only, not the firmware stack.
- `nostr-sdk` / `nostr-connect`: client and signer plumbing.
- `forgesworn/heartwood`: keyless NIP-46 bridge for hardware signers
  (ESP32/Ledger) — the closest product shape.
- `forgesworn/bark`: NIP-07 extension backed by NIP-46.
- `nak` / Nostr Army Knife: `bunker`, `sign event --connect`; useful as an
  independent client for e2e.
- `/storage/src/seedling-m1/internal/nip46`: a local Go NIP-46 client with
  tests, usable as a peer.

## E2E plan

1. Run a local relay (`nak serve` or an in-process relay).
2. Start the bridge in front of `trusted-sim`.
3. Use `nak` or the `nostr` crate to `connect`, `get_public_key`, and
   `sign_event` a test event.
4. Verify the event ID and BIP340 signature independently.
5. Negative paths: unpaired client, wrong session, policy-rejected kind,
   relay-injected request, device rejection, bridge restart.
6. Only then move the same bridge to a real device transport; keep the
   approval on the device.

## Why not now

NIP-46 requires relay/WebSocket plumbing, NIP-04/NIP-44 encryption, pairing,
and a long-running daemon. The local CLI already proves the device-side
signer and policy end to end. The bridge is the next product layer, not a
reason to weaken the device model.
