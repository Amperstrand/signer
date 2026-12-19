# PKCS#11 provider (poor man's HSM compatibility)

Status: **read-only PKCS#11 2.40 provider implemented and tested with OpenSC
`pkcs11-tool`**. It exposes the simulator's P-256 CA key and certificate so
common HSM tooling can be learned and tested without hardware. It is not a
production HSM and does not claim Thales/Luna binary compatibility.

## What it implements

- One slot, one token, one session.
- Objects: P-256 private key (`ca-root`), X.509 certificate (`ca-root-cert`),
  and public key (`ca-root-public`), all with `CKA_ID=01`.
- Mechanisms: `CKM_ECDSA` and `CKM_ECDSA_SHA256`, sign and verify.
- `C_GetFunctionList`, `C_Initialize/Finalize`, `C_GetInfo`,
  `C_GetSlotList/GetSlotInfo/GetTokenInfo`, `C_GetMechanismList/Info`,
  `C_OpenSession/CloseSession/CloseAllSessions`, `C_GetSessionInfo`,
  `C_Login/Logout`, `C_FindObjectsInit/FindObjects/Final`,
  `C_GetAttributeValue`, `C_SignInit/C_Sign`, `C_VerifyInit/C_Verify`.
- Not implemented: key generation/import, token/PIN initialization or
  change, RSA/AES, wrap/unwrap, derive, secure channel, persistence across
  simulator restarts.

## Running modes

The module is a `cdylib` at `target/debug/libtrusted_pkcs11.so`.

### External simulator (recommended for e2e)

Multiple PKCS#11 processes share one token identity:

```bash
target/debug/trusted-sim --card-port 7450 \
  --fixtures /tmp/signer/fixtures --audit /tmp/signer/audit.jsonl \
  --auto-approve < /tmp/signer/console &

export SIGNER_SIM_PORT=7450
export SIGNER_SIM_FIXTURES=/tmp/signer/fixtures

pkcs11-tool --module target/debug/libtrusted_pkcs11.so \
  --show-info --list-slots --list-mechanisms

pkcs11-tool --module target/debug/libtrusted_pkcs11.so \
  --list-objects --login --pin 123456

echo -n "hello" > data.bin
pkcs11-tool --module target/debug/libtrusted_pkcs11.so --login --pin 123456 \
  --sign --mechanism ECDSA-SHA256 --input-file data.bin --output-file sig.bin

pkcs11-tool --module target/debug/libtrusted_pkcs11.so --login --pin 123456 \
  --verify --mechanism ECDSA-SHA256 \
  --input-file data.bin --signature-file sig.bin
```

`scripts/e2e-pkcs11.sh` automates this and additionally verifies the
signature against the certificate public key. It runs in CI after installing
`opensc`.

### Self-contained (single process)

Without `SIGNER_SIM_PORT`, `C_Initialize` spawns `trusted-sim` with
`--auto-approve`. `SIGNER_SIM_BIN` overrides the simulator path. This is
convenient for a single `pkcs11-tool` invocation but each process gets a new
simulator/key, so a later `--verify` in another process will not share the
token identity. Use external mode for cross-process workflows.

## Approval and security

PKCS#11 has no interactive approval step. The provider therefore runs the
simulator with `--auto-approve`: `C_Login` maps to the device PIN, and
`C_Sign` maps to the digest-signing session with automatic approval. This is
a **simulator-only test mode**. A real HSM must enforce authorization in the
token/policy layer; do not auto-approve on hardware.

The module is read-only and exposes only public metadata plus signing. The
private key never leaves the simulator/backend. The PIN is `123456` in the
simulator.

## Ecosystem / Thales mapping

Thales Luna tooling is Luna-specific (`cmu`, `vtoc`, `cklogin`,
`libCryptoki2_64.so`), and this project does not claim binary compatibility
with it. The compatibility target is **standard PKCS#11**, which is the
common denominator used by OpenSC, p11-kit, OpenSSL providers/engines,
EJBCA, Dogtag, and many HSM vendors.

| Thales/Luna-style workflow | Standard PKCS#11 equivalent here |
|---|---|
| `vtoc` (list slots/tokens) | `pkcs11-tool --list-slots` |
| `cklogin` | `pkcs11-tool --login --pin ...` |
| `cmu list` | `pkcs11-tool --list-objects` |
| `cmu sign` | `pkcs11-tool --sign --mechanism ECDSA-SHA256` |
| `cmu cert` / export | `pkcs11-tool --read-object --type cert` |
| `libCryptoki2_64.so` | `target/debug/libtrusted_pkcs11.so` |
| `openssl` with Luna PKCS#11 | OpenSSL PKCS#11 provider/engine (not tested here) |

A future `cmu`-like CLI (`signer-hsm`) can teach the same vocabulary on top
of this module, but it should be clearly labelled as a teaching tool, not a
Thales-compatible client.

## Test matrix

| check | command |
|---|---|
| library loads, version/info | `pkcs11-tool --show-info` |
| slot/token | `pkcs11-tool --list-slots` |
| mechanisms | `pkcs11-tool --list-mechanisms` |
| objects/attributes | `pkcs11-tool --list-objects --login --pin 123456` |
| sign | `pkcs11-tool --sign --mechanism ECDSA-SHA256 ...` |
| verify in a separate process | `pkcs11-tool --verify ...` |
| certificate export | `pkcs11-tool --read-object --type cert --id 01 ...` |

`scripts/e2e-pkcs11.sh` runs all of these and verifies the certificate
public key against the signature.

## Next compatibility steps

1. **OpenSSL integration**: install `pkcs11-provider` (OpenSSL 3) or
   `engine-pkcs11-openssl`, then test `openssl req -engine pkcs11`,
   `openssl ca`, and `openssl x509 -req` with the module. This is the
   common CA workflow.
2. **Thales-style `cmu`-like CLI**: a small `signer-hsm` command with
   `list`, `login`, `sign`, `cert`, and `export` mapped to the module.
3. **PKCS#11 key generation/import**: `C_GenerateKeyPair` and
   `C_CreateObject` for a persistent test token, with the key still
   generated inside the backend.
4. **Satochip backend**: the same PKCS#11 module can front the optional
   Satochip Nostr key once the secure-channel client is added.
