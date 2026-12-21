# Firmware-release signing (design note)

Status: **host application implemented** in `trusted-firmware`; bootloader
integration is not. The digest application can sign a
32-byte image hash, but that is a digest-only approval: the device has not
seen the release metadata and cannot display "what" it is signing beyond the
hash. A release signer should verify a manifest.

## Proposed manifest v1

A canonical, length-prefixed binary manifest keeps the parser small and
deterministic:

```
magic          6 bytes   "SGNFW1"
format_version u16 BE    = 1
target_len     u8        1..=32
target         ASCII     e.g. "stm32f469"
release_len    u8        1..=64
release        ASCII     e.g. "2026.12.19"
image_len      u64 BE    1..=1 TiB
image_sha256   32 bytes  SHA-256 of the firmware image
counter        u64 BE    anti-rollback counter
```

The manifest is the authoritative payload. The device (implemented in
`trusted-firmware`):

1. parses it with strict bounds and printable-ASCII checks;
2. displays target, release, image length, image SHA-256, and counter;
3. applies policy (allowed target, maximum image size, counter floor);
4. computes SHA-256 over the exact manifest bytes;
5. signs that digest with the release key after local approval;
6. returns the DER ECDSA signature (or a small signature envelope).

The bootloader verifies the signature against the release public key,
verifies the image SHA-256, and enforces the counter against a monotonic
value stored in protected flash. The host may distribute the manifest and
signature; it never chooses the signed bytes.

The other half — which bootloader verifies this, Specter's or an
alternative, and what the manifest would need to serve several projects —
is compared in [the research of 2026-12-21](research/2026-12-21-bootloaders-and-release-signing.md).

## Why the digest app is not enough

`DigestApplication` is explicitly labeled **DIGEST ONLY**. Using it for a
release means the user approves 32 opaque bytes and the host can claim they
are the hash of any image. That is acceptable for a generic HSM operation,
but not for release provenance. The manifest interpreter is the missing
piece.

## Security requirements

- Allowed targets are configured on the device, not supplied by the host.
- The counter is checked against protected storage; a host cannot lower it.
- The image hash is verified by the bootloader before jumping to the image.
- The release key is hardware-backed (RDP/PCROP or a secure element).
- The review screen shows the full target/release/hash; long values are
  paged, never truncated silently.
