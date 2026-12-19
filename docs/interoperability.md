# Interoperability

## 1. Standard PKCS#11 hashes on the host

Standard middleware hashes on the host and sends only the digest to the
token:

- PKCS#11 v2.40 `CKM_ECDSA` corresponds only to the ECDSA part that
  processes the hash value; it does not compute the hash.
- `CKM_ECDSA_SHA256` (v3.0) computes the entire ECDSA operation including
  hashing on the token.
- OpenSC `pkcs11-tool --sign` calls `C_Sign` directly; libp11 forwards a
  locally computed digest via `CKM_ECDSA`.

**Conclusion:** a standard PKCS#11 application that submits complete content
to middleware gets a digest-only token operation. That does not satisfy
content-aware authorization. This project does not pretend it does.

## 2. What this prototype implements

| surface | path | semantics |
|---|---|---|
| Companion client (`scripts/trusted/demo_cert_issue.py`) | profile APDUs over the simulator's TCP card surface | content-aware: full CSR reaches the terminal; terminal parses, verifies PoP, applies policy, builds TBS, signs |
| Digest flow (`TT_BEGIN P1=02 P2=02`) | profile APDUs | digest approval only; review says DIGEST ONLY |
| `TT_REJECT` / `TT_CANCEL` | profile APDUs | host may only say no/cancel; approval is local-only |
| `trusted-sim` integration tests | direct `apdu()` calls | same contract without TCP |

On hardware the same APDU contract can ride CCID XfrBlock for the AID
`F0 54 54 50 01`, or CCID Escape (`PC_to_RDR_Escape`, feature tag `0x13`,
gated by `DRIVER_OPTION_CCID_EXCHANGE_AUTHORIZED` in libccid). The original
`ccid-firmware-rs` already handles Escape diagnostics, so the seam exists.

The simulator's TCP framing is VPCD-shaped (2-byte big-endian length) but
adds a prototype `0x81` marker to distinguish a response from an error. A
real `ifd-vpcd` adapter would need a small shim to strip/add that marker, or
the simulator would need a compatibility mode. The APDU bytes themselves are
unchanged.

**Standard vs extension:** standard = digest-only token semantics and
passthrough of every non-profile APDU. Extension = content-bearing profile
APDUs plus local approval. There is no silent fallback between them.

## 3. PKCS#11 provider status

`crates/trusted-pkcs11` is a **documented stub**, not a provider. A future
implementation should expose:

- `C_GetFunctionList`, `C_Initialize/Finalize`
- `C_GetSlotList/GetSlotInfo/GetTokenInfo`
- `C_GetMechanismList` (`CKM_ECDSA`, `CKM_ECDSA_SHA256`)
- `C_OpenSession/CloseSession`
- `C_Login` (profile VERIFY)
- `C_FindObjects/GetAttributeValue`
- `C_SignInit/C_Sign`, `C_VerifyInit/C_Verify`

The `CKM_ECDSA` path must be labeled digest approval and proxy the profile
APDUs; it must never silently claim content awareness. Validate with
`python-pkcs11` (loads a module directly via ctypes, no pcscd required), then
with OpenSC on the bench.

## 4. Bench validation plan

Requires root/hardware, not available in the original sandbox:

1. Install `opensc pcscd vsmartcard-vpcd`; run `trusted-sim` behind the real
   VPCD reader through a small marker shim and smoke-test with
   `pkcs11-tool`.
2. Use SoftHSMv2 as an oracle to diff PKCS#11 mechanism behavior.
3. Implement the minimal PKCS#11 provider and validate with
   `python-pkcs11`, then OpenSC.
4. Cross-check issued certificates with `openssl req` / `openssl x509 -req`
   and `openssl verify`.

## 5. Host dependencies

Python `cryptography` (keygen, CSR, independent verification) and the
OpenSSL CLI (`verify`, `x509 -text`). The demo uses no other host
dependencies.
