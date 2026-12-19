# Threat model

Scope: host-verified prototype. **Not claimed**: FIPS/CC certification,
physical tamper resistance, hardware-backed key isolation (the demo uses a
software backend), a trusted display while running on the host, or
production readiness.

## 1. Assets

| asset | prototype location | target hardware location |
|---|---|---|
| CA private key | `SoftwareBackend` memory (extractable) | RDP/PCROP flash sector or JavaCard |
| device key | host-generated, test-only | device |
| session content (CSR/digest) | terminal RAM, zeroized on cleanup | terminal RAM |
| approval binding | terminal RAM | terminal RAM |
| audit log | simulator JSON file (not tamper-resistant) | hash-chained flash ring |
| PIN | simulator argument / host input | device PIN pad; never leaves device |

## 2. Trust boundaries

```
untrusted host (apps, middleware, companion client)
   │  APDUs (TCP in the sim; CCID/Escape on hardware)
   ▼
trusted terminal boundary (simulator process today; firmware profile later)
   │  interpreter → policy → authoritative payload → digest → backend
   ▼
backend (software / virtual card / future hardware)     trusted UI (LCD + touch)
```

Everything crossing the first boundary is adversarial. The terminal bounds
it, parses strictly, and rejects what it does not fully understand.

## 3. Adversary goals and controls

| # | adversary goal | control | where |
|---|---|---|---|
| A1 | obtain a certificate for unreviewed content | interpreter + review + approval binding; signing only from `Approved` | `trusted-core` |
| A2 | sign a different request than reviewed (TOCTOU) | approval bound to SHA-256(content, key, mechanism, policy, payload); recomputed before sign | `authz.rs`, `Terminal::sign` |
| A3 | reuse a stale/duplicate approval | state machine + binding; rejected sessions never re-approve | `authz.rs` |
| A4 | crash/bypass with malformed or huge DER | strict bounded walker; `MAX_CONTENT` 64 KiB; chunked reception; explicit rejection | `trusted-ca` |
| A5 | smuggle arbitrary extensions into the cert | only SAN and keyUsage; duplicates rejected; anything else hard-rejected | `trusted-ca` |
| A6 | control validity/serial via host fields | validity from trusted clock and policy; serial from terminal RNG | `trusted-ca` |
| A7 | trick digest path into content-aware claims | digest review says DIGEST ONLY; separate mechanism; no silent fallback | `DigestApplication` |
| A8 | bypass approval and call backend directly | backend is private to `Terminal`; no host-callable sign APDU; no APPROVE APDU | `trusted-core`, `trusted-sim` |
| A9 | replay an issued certificate request | fresh TBS each time (serial + clock); no cert cache | `trusted-ca` |
| A10 | tamper audit log | out of scope in the sim; hardware design is a hash chain | `audit.rs` |
| A11 | extract CA key through public interfaces | backend exposes public keys only; `NON_EXTRACTABLE` capability; virtual card keeps the scalar private | `trusted-backend` |
| A12 | brute-force PIN | try counter, `6983` lockout; backend enforces | `trusted-backend` |
| A13 | read a previous session's result | result is bound to the exact completed session; cleanup/new session clears it | `trusted-sim` |
| A14 | silently truncate malformed APDUs | strict `Lc`/length checks return `6700` | `trusted-sim::apdu` |

## 4. Explicit gaps

- The simulator runs on the host. An adversary controlling the host controls
  the simulator process. Screenshots prove the flow, not a trusted display.
- `SoftwareBackend` keys are extractable by design. Only
  `VirtualCardBackend` (a simulation) and a future hardware backend model
  non-extractability.
- Audit records are plain JSON lines, not authenticated.
- The APDU surface is plaintext; no secure messaging yet.
- The PKCS#11 module is a read-only simulator surface: it signs only after the device verifies the PIN, it auto-approves in the simulator, and it is not a production HSM.
- No physical STM32F469 run, no signer Renode lane, no LCD/touch, and no hardware key storage. The blink image boots under Renode.
- Long review field values are truncated to 200 bytes in the APDU response;
  the trusted UI shows the full value. A future protocol revision should
  page them.

## 5. Design invariants

1. Never let host-supplied bytes become the CA signing digest. The terminal
   builds the TBS and computes SHA-256 over it.
2. For the digest path, never claim content awareness. Label it DIGEST ONLY.
3. Never persist approvals across sessions or approve a session whose review
   was not rendered.
4. Never widen the issuance policy to make a request fit.
5. Never log secrets (keys, PINs). The audit schema has no free-text field
   fed from request bytes.
6. Never let a result outlive its session.

## 6. Hardware hardening backlog

- RDP level 2 / PCROP-protected key sector; signed bootloader and image
  attestation.
- Hash-chained audit records in a reserved flash sector.
- Secure messaging (SCP02-style or ECDH+AES).
- Hardware RNG for serials/nonces.
- Independent review of the key-storage and boot paths before production.
