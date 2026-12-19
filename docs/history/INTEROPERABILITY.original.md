# INTEROPERABILITY.md — existing tooling compatibility (Milestone D)

## 1. Where hashing happens in standard PKCS#11 (research finding, decisive)

Standard middleware hashes on the HOST and sends only the digest to the token:

- OASIS PKCS#11 v2.40 §2.3.6: `CKM_ECDSA` "corresponds only to the part of
  ECDSA that processes the hash value — it does not compute the hash value".
  v3.0 §2.3.13: `CKM_ECDSA_SHA256` "computes the entire ECDSA specification,
  including the hashing" (token hashes raw data). URLs in PRIOR-ART.md §4.
- OpenSC `pkcs11-tool --sign` calls `C_Sign` directly (no local hashing for
  ECDSA; `--hash-algorithm` is explicitly rejected for ECDSA mechanisms).
- libp11 (`src/p11_pkey.c`): OpenSSL EVP hashes locally; libp11 forwards the
  pre-computed digest via `CKM_ECDSA` (`pkcs11_ec_sign_raw`).

**Conclusion**: an application that "submits complete content to its
middleware" gets a digest-only token op. That does NOT satisfy content-aware
authorization, and this prototype does not pretend it does.

## 2. What this prototype implements

| surface | path | semantics |
|---|---|---|
| Companion client (Python, `scripts/trusted/demo_cert_issue.py`) | profile APDUs over TCP card surface (VPCD-shaped framing) | **content-aware**: full CSR bytes reach the terminal; terminal parses, verifies PoP, applies policy, builds the TBS, computes the digest, signs |
| `TT_SIGN_DIGEST` (INS 0x60) | profile APDUs | **digest approval only** — explicit `Coverage::DigestOnly`, never presented as content signing |
| Host `TT_REJECT`/`TT_CANCEL` | profile APDUs | host may only say NO; approval is exclusively a local UI event (no APPROVE APDU exists) |

On real hardware the same APDU contract rides CCID XfrBlock for the AID
`F0 54 54 50 01` and/or CCID Escape (`PC_to_RDR_Escape`,
`FEATURE_CCID_ESC_COMMAND 0x13`, gated by
`DRIVER_OPTION_CCID_EXCHANGE_AUTHORIZED` in libccid) — the firmware already
handles Escape 0xD0 diagnostics, so the seam exists.

**Standard vs extension**: standard = the digest-only token surface (PKCS#11
`CKM_ECDSA` semantics) and every non-profile APDU passthrough to the physical
card. Extension = the content-bearing profile APDUs + local-approval model.
No silent fallback exists between the two (THREAT-MODEL.md §5).

## 3. PKCS#11 module status: designed, not implemented

A minimal PKCS#11 provider (cdylib) was planned (`crates/trusted-pkcs11`,
skeleton present) with: `C_GetFunctionList`, `C_Initialize/Finalize`,
`C_GetSlotList/GetSlotInfo/GetTokenInfo`, `C_GetMechanismList` (CKM_ECDSA,
CKM_ECDSA_SHA256), `C_OpenSession/CloseSession`, `C_Login` (profile VERIFY),
`C_FindObjects/GetAttributeValue`, `C_SignInit/C_Sign`, `C_VerifyInit/
C_Verify`. Timebox lost to the end-to-end milestone (see REPORT.md honest
matrix); **status: designed, not implemented** — the crate is a documented
stub. What exists instead and is tested: the companion client over the same
card surface a PKCS#11 module would proxy to.

## 4. Bench validation plan (requires root/hardware, not available in sandbox)

Blocked in this sandbox (no dpkg root; BLOCKERS.md B1): pcscd, OpenSC
(pkcs11-tool), SoftHSM2, VPCD. On the bench:

1. Install `opensc pcscd vsmartcard-vpcd`; run trusted-sim behind the real
   VPCD reader (framing-compatible) → `pkcs11-tool --module ...` smoke tests.
2. SoftHSMv2 as an oracle to diff PKCS#11 mechanism behavior.
3. A minimal PKCS#11 provider in Rust (design above) validated with
   `python-pkcs11` (works without pcscd — module loads via ctypes) — this is
   the recommended first implementation step for Milestone D follow-up.
4. `openssl req -new` + `openssl x509 -req` round-trip cross-checks against
   the issued certificate (already demonstrated headlessly; see EVIDENCE.md).

## 5. Python client dependencies

`cryptography` 44.0.3 (keygen + CSR + independent verification), OpenSSL CLI
3.5.9 for `verify`/`x509 -text`. No other host dependencies.
