# PKCS#11 module (poor man's HSM)

Status: **implemented and tested** with OpenSC `pkcs11-tool`, OpenSSL's
PKCS#11 provider (loading the key, signing, and `openssl ca`), and the Rust
`cryptoki` client. Its behaviour is checked against SoftHSMv2 as the
reference token. It is not a production HSM and does not claim Thales/Luna
binary compatibility.

## What the token is

One slot with one read-only token that exposes the simulator's P-256 CA key
as three objects sharing `CKA_ID = 01`:

| object | label | notes |
|---|---|---|
| private key | `ca-root` | signs; sensitive, never extractable, no key material in the module |
| public key | `ca-root-public` | the SEC1 point and P-256 parameters |
| certificate | `ca-root-cert` | the root certificate (`CKA_VALUE`) |

- Mechanism: `CKM_ECDSA`. The result is the raw `r || s` pair, 64 bytes, as
  PKCS#11 v2.40 section 2.3.1 requires ("the concatenation of the ECDSA
  values r and s ... always of length 2 nLen"). Clients convert it to DER for
  X.509: OpenSSL's provider does it itself, and `pkcs11-tool` writes it
  verbatim.
- Login: `C_Login` verifies the PIN on the device. Login belongs to the
  token, and it ends on the device: `C_Logout`, closing the last session,
  `C_Finalize` and a failure while signing each send `TT_DEAUTH`, so the
  card needs the PIN again. The device also ends it by itself after two
  minutes without an APDU ([apdu.md](apdu.md#a-login-that-is-left-idle));
  the module keeps no PIN, so it cannot log in again on its own: the next
  signature fails, the login ends as under *Fail closed*, and the
  application logs in again. `C_SignInit` refuses with
  `CKR_USER_NOT_LOGGED_IN` until then.
- Not provided: key generation or import, token or PIN management, RSA, AES,
  digests on the token, `C_Verify`, wrap/unwrap, and persistence across
  simulator restarts. All of it returns `CKR_FUNCTION_NOT_SUPPORTED` or
  `CKR_TOKEN_WRITE_PROTECTED`.

## What is reused, and what is ours

The PKCS#11 state machine is [`native-pkcs11`](https://github.com/google/native-pkcs11)
(Google, Apache-2.0 2.40-era `0.2.27`): the function list, sessions, object
search, attributes, sign contexts, and `CKR_FUNCTION_NOT_SUPPORTED` for every
function it does not implement. It is the framework behind Google's platform
key-store modules and Cosmian's vendor loaders.

| file | role |
|---|---|
| `crates/trusted-pkcs11/src/backend.rs` | the three objects as `native-pkcs11` backend traits |
| `crates/trusted-pkcs11/src/adapter.rs` | how to reach the simulator, PIN login, the once-per-operation signing rule |
| `crates/trusted-pkcs11/src/functions.rs` | `C_GetFunctionList` and the entries that must describe the signer |
| `crates/trusted-pkcs11/tests/client.rs` | the `cryptoki` client test |

`native-pkcs11` models a platform key store with a protected authentication
path, so a few entries are replaced through its `custom-function-list`
feature. Each replacement (`signer_C_*`) first delegates to the framework's
function of the same name, which keeps the argument checks in one place:

| entry | why the framework's version is not enough |
|---|---|
| `C_GetFunctionList` | registers the signer backend; the framework's list says version 2.04 |
| `C_GetInfo`, `C_GetSlotInfo`, `C_GetTokenInfo` | identity strings; the framework reports "google", Cryptoki 3.1, and no login requirement |
| `C_Initialize`, `C_Finalize` | start and stop the simulator in self-contained mode |
| `C_Login`, `C_Logout` | the framework accepts any login; here the device verifies the PIN, and a logout ends it on the device |
| `C_GetSessionInfo` | the framework reports every session as logged in, so clients never send the PIN |
| `C_OpenSession`, `C_CloseSession`, `C_CloseAllSessions` | track open sessions, so the last close logs out |
| `C_SignInit` | require a login before a signing context exists, and start a new device operation |
| `C_GetMechanismList`, `C_GetMechanismInfo` | advertise ECDSA only; the framework also lists RSA |
| `C_FindObjectsInit`, `C_FindObjects`, `C_FindObjectsFinal` | list objects in a stable order; the framework's object store is a hash map, so its order changes from run to run |

Signatures are not transformed: the device already returns `r || s`. RustCrypto
(`p256`) verifies them in tests.

## Where the objects come from

- The **public key** is read from the device with `TT_PUBKEY` when the module
  starts. A token serves its own public key; nothing on the host has to be
  trusted for it.
- The **certificate** is read from the simulator's fixtures directory
  (`SIGNER_SIM_FIXTURES/ca_root.der`), because the simulator composes its own
  root certificate outside the card protocol and offers no instruction to
  read it. `x509-cert` checks at start-up that the key the device gave is
  the one in that certificate, and the module does not initialize if they
  differ. On real hardware the root certificate is published by whoever
  operates the CA, and the module would take it from configuration.

## Signing rules

- **DIGEST ONLY.** The module sends the digest to the device's digest
  application, which reviews it as "DIGEST ONLY - the terminal has NOT seen
  any content". Hashing happens in the client (OpenSSL hashes in software when
  the token offers no digest mechanism).
- **Any length is taken.** PKCS#11 gives `CKM_ECDSA` an input of any length
  and has the token reduce it to the order of the curve (v2.40, Current
  Mechanisms, section 2.3.6: "Input the entire raw digest. Internally, this
  will be truncated"). A 20-byte hash is padded on the left and a 64-byte one
  keeps its leftmost 32 bytes, so a client that hashes with SHA-1 or SHA-512
  is signed as it is on any other token. SoftHSMv2 is the reference: its
  signatures over 20-, 31- and 33-byte inputs verify for the same 32 bytes.
  The module used to refuse them with `CKR_ARGUMENTS_BAD`.
- **Once per operation.** A client may call `C_Sign` once to learn the
  signature length and again to fetch it (`pkcs11-tool` does). The device
  signs at the first call; the second is answered from that result, and a new
  `C_SignInit` asks the device again. The e2e test asserts one audit `sign`
  record per client signature.
- **Fail closed.** If the device refuses or the transport fails during
  signing, the login is ended on the device and the next `C_SignInit`
  reports `CKR_USER_NOT_LOGGED_IN`.

## Running modes

The module is `target/debug/libtrusted_pkcs11.so`.

### External simulator (what the stories use)

Separate processes share one token identity:

```bash
target/debug/trusted-sim --card-port 7460 \
  --fixtures /tmp/signer/fixtures --audit /tmp/signer/audit.jsonl \
  --auto-approve < /tmp/signer/console &

export SIGNER_SIM_PORT=7460 SIGNER_SIM_FIXTURES=/tmp/signer/fixtures
module=target/debug/libtrusted_pkcs11.so

pkcs11-tool --module $module --show-info --list-slots --list-mechanisms
pkcs11-tool --module $module --list-objects --login --pin 123456
pkcs11-tool --module $module --read-object --type cert --id 01 --output-file ca.der

# Sign a digest; convert r || s to DER with OpenSSL's ASN.1 template.
openssl dgst -sha256 -binary -out digest message
pkcs11-tool --module $module --login --pin 123456 --sign --mechanism ECDSA \
  --input-file digest --output-file raw
r=$(xxd -p -c 64 -s 0 -l 32 raw); s=$(xxd -p -c 64 -s 32 -l 32 raw)
printf 'asn1=SEQUENCE:ecdsa_sig\n\n[ecdsa_sig]\nr=INTEGER:0x%s\ns=INTEGER:0x%s\n' $r $s > raw.asn1
openssl asn1parse -genconf raw.asn1 -out message.sig
openssl x509 -inform DER -in ca.der -pubkey -noout -out ca-pub.pem
openssl dgst -sha256 -verify ca-pub.pem -signature message.sig message
```

### OpenSSL's PKCS#11 provider

With `/etc/ssl/openssl.cnf` or a private config activating the provider
(`pkcs11-module-path` = the module, `pkcs11-module-token-pin` = the PIN):

```bash
export OPENSSL_CONF=/tmp/signer/openssl.cnf
# PKCS#11 URIs percent-encode CKA_ID (RFC 7512): %01 is the byte 0x01.
openssl pkey -provider pkcs11 -in 'pkcs11:id=%01;type=private' -noout
openssl pkeyutl -provider pkcs11 -inkey 'pkcs11:id=%01;type=private' \
  -sign -rawin -in message -out message.sig
openssl dgst -sha256 -verify ca-pub.pem -signature message.sig message
```

The CA workflow is `openssl ca` with `private_key = pkcs11:id=%01;type=private`
in its configuration; the script writes one and verifies the issued
certificate against the root.

### Self-contained

Without `SIGNER_SIM_PORT`, `C_Initialize` starts `trusted-sim`
(`SIGNER_SIM_BIN` overrides the path) with automatic approval and `C_Finalize`
stops it. Each process gets a new simulator and key, so use external mode for
anything that spans processes.

## Environment

| variable | meaning |
|---|---|
| `SIGNER_SIM_PORT`, `SIGNER_SIM_FIXTURES` | attach to a running simulator |
| `SIGNER_SIM_BIN` | simulator to start otherwise |
| `SIGNER_PKCS11_TRACE` | opt in to `tracing` output filtered by `RUST_LOG` |

The module is silent by default. Tracing keeps per-thread state that glibc
destroys before a host's exit handlers run, so with tracing enabled at `INFO`
or below a host that calls back into the module while exiting (OpenSSL's
`OPENSSL_cleanup` does) can abort at exit, after its work is done. Use it for
diagnosis only.

## Approval and security

PKCS#11 has no interactive approval step. The simulator therefore runs with
`--auto-approve` whenever the module starts it, and external mode requires a
simulator started that way. This is a **simulator-only test mode**: a real
deployment needs a policy that fits the PKCS#11 model, and auto-approval must
never reach a hardware signer.

The module never holds key material. It retains the PIN only while the device
verifies it, keeps the verified connection as the login state, and logs no
PIN, digest, or signature: errors carry a static step name and, when the
device refused, its status word.

## Test matrix

| check | tool |
|---|---|
| library loads, version 2.40, exported `C_GetFunctionList` | `pkcs11-tool --show-info`, `nm -D` |
| slot and token flags (login required, read-only) | `pkcs11-tool --list-slots` |
| mechanisms (ECDSA only) | `pkcs11-tool --list-mechanisms` |
| objects and attributes | `pkcs11-tool --list-objects --login` |
| certificate export | `pkcs11-tool --read-object --type cert` |
| sign, wrong PIN, one device signature per client signature | `pkcs11-tool`, audit log |
| signature verifies with the certificate key | `openssl asn1parse`, `openssl dgst` |
| key loading and signing through a provider | `openssl pkey`, `openssl pkeyutl` |
| CA issuance with the token key | `openssl ca`, `openssl verify` |
| login state, token-wide login, last-session logout, raw signature | `cargo test -p trusted-pkcs11` (`cryptoki` client) |
| a forked child initializes the module, and its finalize and its signing never reach the parent's simulator, its files or its login | `pkcs11-tool --test-fork`; `cargo test -p trusted-pkcs11` (the fork test) |
| the public key is the device's, read with `TT_PUBKEY` | start-up check against the certificate, the [card-protocol story](stories/talk-to-the-card-directly.md) |
| thirty cycles of loading, using and unloading the module in one process each start one simulator and end it, and leave none behind | `cargo test -p trusted-pkcs11` (the cycles test) |

The [HSM-tooling story](stories/use-standard-hsm-tooling.md) runs every
shell row and shows the output; its OpenSSL provider scenarios are left out
where the provider is not installed, and the story says so. SoftHSMv2 is the
oracle for questions about standard behaviour: it is where the raw `r || s`
form of `CKM_ECDSA` was confirmed before the module was changed to match.

## Differences a learner will notice

These come from `native-pkcs11` and are left as they are:

- `C_Verify` is not implemented, and the mechanism does not advertise
  `CKF_VERIFY`. Verify with the exported certificate's public key, as a CA
  does.
- Public key objects have no `CKA_VERIFY`, so `pkcs11-tool --list-objects`
  prints "Usage: none" for them and warns about `CKA_ENCRYPT`, `CKA_VERIFY`,
  `CKA_VERIFY_RECOVER` and `CKA_WRAP`.
- Private key objects are listed before login. Only signing needs the PIN.
- A listing always has the same order: the profile object, then the
  certificate, the public key and the private key.
- A PKCS#11 3.0 "profile object" (`CKP_BASELINE_PROVIDER`) is listed.
- `openssl x509 -req ... -CAkey pkcs11:...` fails inside OpenSSL 3.0's own
  application code ("operation not supported for this keytype") before any
  call to the module. `openssl ca` and `openssl req -x509` work.
- `pkcs11-tool --test` says "Signatures: not implemented" on this token.
  That is the tool, not the module: its signature test is for RSA only (its
  own heading says "currently only for RSA") and wants a read/write session.
  Signing is covered by `pkcs11-tool --sign`, by OpenSSL, by `cryptoki` and
  by the stories.

A forked child is safe with this module. It inherits the module's state, and
the state is its parent's (the simulator, its files, the socket), so the
first thing it does with the module is to forget what it inherited without
touching it. It answers `CKR_CRYPTOKI_NOT_INITIALIZED` until it calls
`C_Initialize` itself, which then works as on a module just loaded.
`pkcs11-tool --test-fork` checks that, and the fork test checks that a child
which only finalizes, or which signs with an inherited session, leaves the
parent's simulator, files and login alone.

A process may also load and unload the module again and again, as a CA
that re-reads its configuration does. The module signs on the one
connection of a login, so a signature leaves nothing behind; and each
`C_Initialize` starts one simulator and its `C_Finalize` ends it: the
cycles test does this thirty times over and asks the kernel, after each,
how many children the process has.

## Ecosystem and Thales mapping

Thales Luna tooling is Luna-specific (`cmu`, `vtoc`, `cklogin`,
`libCryptoki2_64.so`), and this project does not claim binary compatibility
with it. The compatibility target is **standard PKCS#11**, the common
denominator behind OpenSC, p11-kit, OpenSSL's provider, EJBCA, Dogtag, and
the vendor modules. Cosmian's `luna_pkcs11_loader` and its sibling loaders
are built on the same `native-pkcs11` framework as this module (they are
Business Source License 1.1 and are not used here).

| Luna-style workflow | Standard PKCS#11 here |
|---|---|
| `vtoc` | `pkcs11-tool --list-slots` |
| `cklogin` | `C_Login` with the device PIN |
| `cmu list` | `pkcs11-tool --list-objects --login` |
| `cmu sign` | `pkcs11-tool --sign --mechanism ECDSA` |
| `cmu cert` / export | `pkcs11-tool --read-object --type cert` |
| `libCryptoki2_64.so` | `target/debug/libtrusted_pkcs11.so` |
| OpenSSL with the Luna provider | `openssl -provider pkcs11` |

## Next steps

1. A `C_Verify` for the public key, if `native-pkcs11` grows a way to
   supply it; until then a client verifies with the exported certificate.
2. Upstream the small gaps to `native-pkcs11` (public key `CKA_VERIFY`, an
   exit-safe tracing path) instead of carrying more replacements.
3. A `cmu`-like `signer-hsm` teaching CLI on top of `cryptoki`.
4. Front the optional Satochip backend once its secure-channel client exists.
