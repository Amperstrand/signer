# Interoperability

## 1. Standard PKCS#11 hashes on the host

Standard middleware hashes on the host and sends only the digest to the
token:

- PKCS#11 v2.40 `CKM_ECDSA` corresponds only to the ECDSA part that
  processes the hash value; it does not compute the hash.
- `CKM_ECDSA_SHA256` computes the entire ECDSA operation including hashing
  on the token. This module does not offer it.
- `CKM_ECDSA` returns the raw `r || s` pair, always `2 * nLen` octets
  (v2.40 section 2.3.1). SoftHSMv2 does the same; OpenSSL's provider converts
  it to DER, and so must any other X.509 client.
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
| `TT_PUBKEY` / `TT_DEAUTH` | profile APDUs | a host reads public keys without the PIN and ends its own login; neither can open the terminal |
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

`crates/trusted-pkcs11` is a **read-only PKCS#11 2.40 module** for the
simulator's P-256 CA key, built on Google's `native-pkcs11` framework. It is
tested with OpenSC `pkcs11-tool`, OpenSSL's PKCS#11 provider (key loading,
signing, `openssl ca`), and the Rust `cryptoki` client, and its behaviour is
compared with SoftHSMv2. It is a poor-man's-HSM compatibility surface, not a
production HSM. It provides:

- `C_GetFunctionList`, `C_Initialize/Finalize`
- `C_GetSlotList/GetSlotInfo/GetTokenInfo`
- `C_GetMechanismList` (`CKM_ECDSA` only)
- `C_OpenSession/CloseSession/GetSessionInfo`
- `C_Login/Logout` (device PIN)
- `C_FindObjects/GetAttributeValue`
- `C_SignInit/C_Sign`

Not implemented: `C_Verify`, key generation/import, token/PIN
initialization or change, digests, RSA/AES, wrap/unwrap, derive,
persistence. The module signs only after the device verifies the PIN, and
the simulator runs with `--auto-approve` because PKCS#11 has no interactive
approval; this is a simulator-only test mode. See [pkcs11.md](pkcs11.md) for
the tested commands, the differences a learner will notice, and the
Thales/Luna-style tooling mapping.

## 4. Bench validation plan

Requires root/hardware, not available in the original sandbox:

1. Install `opensc pcscd vsmartcard-vpcd`; run `trusted-sim` behind the real
   VPCD reader through a small marker shim and smoke-test with
   `pkcs11-tool`.
2. Use SoftHSMv2 as an oracle to diff PKCS#11 mechanism behavior. Done for
   `CKM_ECDSA`: it settles that tokens return raw `r || s`.
3. Build on `native-pkcs11` rather than a hand-written module, and validate
   with `pkcs11-tool`, OpenSSL's provider and the `cryptoki` client. Done.
4. Cross-check issued certificates with `openssl req` / `openssl x509 -req`
   and `openssl verify`.

## 5. Host dependencies

Python `cryptography` (keygen, CSR, independent verification) and the
OpenSSL CLI (`verify`, `x509 -text`). The demo uses no other host
dependencies.
