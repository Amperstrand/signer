# Nostr event signing (design note)

Status: **not implemented**. Nostr is a good fit for the trusted-terminal
model because the event is self-contained and the user can review the
semantics before signing.

## What changes

- **Curve/signature:** NIP-01 uses BIP340 Schnorr over secp256k1 with
  SHA-256 event IDs, not ECDSA P-256. Add a new `SignBackend` mechanism
  (`SchnorrSecp256k1Sha256`) and a secp256k1 implementation; do not reuse the
  P-256 CA backend.
- **Application:** add `AppId::NostrEvent` and a `NostrApplication` that
  parses the canonical event JSON (bounded), computes the event ID, and
  displays kind, pubkey, created_at, tags, content hash, and a short content
  preview.
- **Approval:** the approval binding already covers the authoritative payload
  (the event ID or canonical event bytes). The user approves the displayed
  event; the host never supplies the event ID to sign.
- **Key:** the Nostr key is a device key. Derivation from a seed is a policy
  decision; it must not silently reuse the CA key.

## Open questions

- Which JSON parser and canonicalization rules? NIP-01 is specific; a
  hand-written bounded parser may be safer than a general JSON crate.
- How much of the content is displayed? Long content should be paged and
  hashed, with a clear "content not fully shown" assumption.
- Should the device verify a relay-provided event or only sign locally
  composed events? The latter is the safer default.

No code exists for this yet; the roadmap item is deliberately separate from
the CA/digest work.
