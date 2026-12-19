# THREAT-MODEL.md — trusted HSM & CA prototype

Scope: educational/functional prototype. **Not claimed**: FIPS or CC
certification, physical tamper resistance, production readiness, hardware-backed
key isolation (when using the software backend), or trusted-display guarantees
while running inside a host simulator.

## 1. Assets

| asset | location (prototype) | location (target HW) |
|---|---|---|
| disposable test CA private key | simulator backend (software) | firmware key sector / JavaCard (RDP/PCROP protected) |
| device keys | host (attacker-controlled, disposable) | device |
| session content (CSR etc.) | terminal RAM, zeroized after use | terminal RAM |
| approval bindings | terminal RAM (bound to request hash) | terminal RAM |
| audit log | simulator JSON file | flash ring + authenticated records (future) |
| PIN | simulator arg (default `123456`) | pinpad entry, never leaves device |

## 2. Trust boundaries

```
untrusted host (apps, middleware, companion client)
   │  APDUs (CCID/PC/SC; TCP card surface in the sim)
   ▼
trusted terminal boundary (firmware profile / simulator)
   │  interpreter → policy → TBS → digest → backend
   ▼
backend (virtual card / software / JavaCard)   trusted UI (LCD + touch)
```

Everything crossing the first boundary is adversarial input: bounded parsing,
canonical-DER enforcement, explicit rejection on anything unsupported.

## 3. Adversary goals and controls

| # | adversary goal | control | where |
|---|---|---|---|
| A1 | obtain a certificate for unreviewed content | interpreter + review + approval binding; signing only from `Approved` state | authz.rs |
| A2 | sign a *different* request than reviewed (TOCTOU) | approval bound to SHA-256(content, key, mechanism, policy, review); recompute before sign | authz.rs |
| A3 | reuse a stale/duplicate approval | monotonic approval seq + state check; rejected sessions never re-approve | authz.rs |
| A4 | feed malformed/huge DER to crash or bypass | `der` crate enforces canonical DER; MAX_CONTENT 64 KiB; chunked reception; fuzzable parse | csr.rs |
| A5 | smuggle arbitrary extensions into the cert | policy allows only SAN/KU; anything else ⇒ hard reject | policy.rs |
| A6 | control validity/serial via host fields | validity from trusted clock + policy clamp; serial generated on terminal | issue.rs |
| A7 | trick digest path into "content-aware" claims | digest ops carry explicit "Digest approval" label in UI + audit; CA profile never falls back silently | core/ui |
| A8 | bypass approval entirely (call backend directly) | backend reachable only through `Terminal`; firmware seam intercepts before card delegation; no host-callable sign except PIN-verified digest op | dispatcher |
| A9 | replay an issued certificate request | issuance = fresh TBS each time (serial + clock); no cert cache | issue.rs |
| A10 | tamper audit log | out of scope in sim (documented); HW design = append-only flash ring + hash chain (future work §7) | audit.rs |
| A11 | extract CA key through public interfaces | backend exposes public keys only; `NON_EXTRACTABLE` capability flag; virtual card holds keys in its own memory | backend |
| A12 | PIN brute force | 3-try counter, 6983 lockout; rate limit on sim | backend card |

## 4. Explicit gaps (prototype)

- The *simulator* executes on the host — an adversary controlling the host
  controls the simulator process. Screenshots/UI prove the *flow*, not a
  trusted display. On HW the LCD/touch path must be hardware-enforced (no host
  frame injection), which the CCID descriptor + firmware seam make possible but
  is **not** implemented here.
- Software backend keys are extractable by design; only `VirtualCardBackend`
  and a future JavaCard backend represent non-extractable keys.
- Audit records are not authenticated in this prototype (JSON lines).
- The PKCS#11 shim implements a subset (no key generation, no session
  multiplexing); its `CKM_ECDSA_SHA256` path deliberately requires the
  content-aware session rather than silently hashing like a standard token.
- No secure-channel on the profile APDUs yet (PIN-verified, plaintext) — MAC/
  encryption would follow the Satochip/Keycard secure-channel pattern (see
  PRIOR-ART.md §3).

## 5. Standard CCID passthrough interaction

With the profile disabled, firmware behavior is byte-identical to upstream
(no code path added). With the profile enabled, only APDUs matching the profile
AID are diverted; all other traffic — including PPS, T=0/T=1 framing, other
AIDs — flows to the physical card unchanged. There is no silent fallback from
content-aware signing to digest-only signing: the two surfaces are distinct
INS codes with distinct authorization semantics, and the CA application refuses
to run through the digest path.

## 6. What would break the model (design invariants to preserve)

1. Never let host-supplied bytes become the signing digest (TBS must be
   terminal-built; digest path must remain labeled digest-only).
2. Never persist approvals across sessions or accept approvals for sessions
   whose review was never rendered.
3. Never widen the policy allowlist to make a request "fit".
4. Never log secrets (keys, PINs) — audit schema enforces fields, no free-text
   from request content.

## 7. Future hardening (physical device)

- Flash-resident CA key behind RDP level 2 / PCROP; initial attestation via
  CRC/HASH unit over the app image; signed bootloader per
  docs/SECURITY_AND_BOOTLOADER.md.
- Authenticated persistent audit: hash-chained records in the reserved flash
  sector, exported via profile APDU for off-device verification.
- Secure messaging on profile APDUs (SCP02-style or ECDH+AES like Keycard SC v2).
- True RNG for serials/nonces from the STM32 hardware RNG (software RFC6979
  remains for deterministic test vectors).
