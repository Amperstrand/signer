# Review of a parallel session's work (2026-12-20)

A second agent worked on this repository in parallel, from commit `8308178`
(its files are dated 2026-12-19, 17:10 to 18:00), and left a session report
and a source archive outside git. None of its four commits is in this
history. The archive carries no `.git`, so its tree was compared with the
base commit it matches most closely: 82 files identical, 25 different, 5103
diff lines.

This note records what was taken, what was changed on the way in, and what
was left, with the reason for each. The code here was written for this
repository; nothing was copied from the archive.

## 1. Protocol and simulator

| change in the other session | verdict here | reason |
|---|---|---|
| audit log written as valid JSON | adopted | ours wrote `"key_id":none`, outside quotes, on every line without a session (review finding F1 of the other session) |
| `TT_PUBKEY` (`80 5B`), public keys without the PIN | adopted, format changed | a token has to serve its own public key; the module read it from a file the simulator writes |
| `TT_DEAUTH` (`80 5C`), the host ends its login | adopted, moved into `Terminal` | our logout only forgot the login in the module's process; the device stayed unlocked |
| console command `autoreview` | not taken | the simulator already has `--auto-approve` at start-up, which cannot be switched on later by anything that reaches the console |
| a PKCS#11 provider written by hand | not taken | ours is the `native-pkcs11` framework; the other session's was a starting point for this one |
| PyKCS11 and OpenSSL interop scripts | not taken | the stories cover the same calls with `pkcs11-tool`, the OpenSSL provider and `cryptoki` |

### The audit log

`AuditEvent::to_json_line` lives in `trusted-core`, so the simulator's file
and the firmware's console write the same line. It is written by hand rather
than with `serde_json`, to keep `trusted-core` at its two dependencies; a
unit test parses the line with `serde_json` (a dev-dependency) for all
eleven operation kinds with every optional field empty and with all of them
set. The stories no longer count records by looking for a substring: every
line has to parse, and one that does not is an error.

### `TT_PUBKEY`

The other session's shape is kept: algorithm code, then the point; `01` is
P-256, `02` is secp256k1; an unknown key is `6A86`. Two things differ.

- **The secp256k1 point is the x-only coordinate** (32 bytes), which is what
  `SignBackend::public_key` already returns, not a 65-byte point.
- **The instruction is strict**: data, or any P2 other than zero, is `6A80`.

Reading a public key without the PIN is a decision about exposure, and it is
written down as one in [threat-model.md](../threat-model.md) (A15 and the
gaps section): the device shows which CA it is and which Nostr key it holds
to anyone who can reach the card. That is accepted because a host needs the
key to build a request at all: a Nostr event must name the device's key.

The host code now uses it. `signer-cli` and the Nostr story used to read
both public keys from the simulator's console, which is a trusted channel a
real device does not offer a host; they read them from the card.

### `TT_DEAUTH`

The other session composed the instruction in the simulator's dispatcher:
`cleanup`, clear the result, forget the PIN. The same three steps belong to
the terminal, because the firmware will need them too, so
`Terminal::deauthenticate` does them and writes an audit record
(`auth`, `deauthenticated`). The simulator's dispatcher calls it and also
returns the display to idle: a review that no longer exists must not stay on
the screen. `cleanup` already dropped the PIN at the backend, so a host that
had no way to reach it could not log out.

The PKCS#11 module sends it from every path that ends a login: `C_Logout`,
the last `C_CloseSession`, `C_CloseAllSessions`, `C_Finalize`, and a failure
while signing. The `cryptoki` test opens a second connection to the same
simulator and asks for a request: it must be refused with `6982`. With the
device call removed the test fails, so the assertion is worth something.

### What the other session's PKCS#11 tests assert, against this module

| behaviour | this module |
|---|---|
| wrong PIN is `CKR_PIN_INCORRECT`, locked is `CKR_PIN_LOCKED` | yes |
| `CKM_ECDSA_SHA256` and friends are `CKR_MECHANISM_INVALID`; the token does not hash | yes: the mechanism list is `CKM_ECDSA` alone |
| signing after logout is `CKR_USER_NOT_LOGGED_IN` | yes |
| `CKA_EC_POINT` is the DER OCTET STRING around the point; `CKA_EC_PARAMS` is P-256 | yes, from the framework |
| token flags say `CKF_LOGIN_REQUIRED` | yes |
| a digest that is not 32 bytes is `CKR_DATA_LEN_RANGE` | **neither module was right.** The standard takes any length |

The other session ran `openssl x509 -req -CAkey pkcs11:...` with OpenSSL
3.5.9 and `pkcs11-provider` 0.6, where it works. With OpenSSL 3.0.13 it
fails inside OpenSSL before the module is called; that is a version
difference, and [pkcs11.md](../pkcs11.md) says which commands work here.

### A hash of another length

The other session's module answered `CKR_DATA_LEN_RANGE` to a 31-byte input
and said the length "must be exactly 32 for CKM_ECDSA here". Ours answered
`CKR_ARGUMENTS_BAD`, which this note first recorded as
`CKR_FUNCTION_FAILED`, from memory: wrong.

PKCS#11 v2.40, Current Mechanisms, section 2.3.6 (Table 32) gives `CKM_ECDSA`
the input length "any": "Input the entire raw digest. Internally, this will
be truncated to the appropriate number of bits." Section 2.3.1 says which
bits: the leftmost up to the length of the order. SoftHSMv2 2.6.1 follows it
(`OSSLECDSA.cpp` hands the data to `ECDSA_do_sign`, which does that
reduction), and it was measured: SoftHSMv2 signed inputs of 20, 31, 33 and 32
bytes, and each signature verified for the reduced 32 bytes.

The module now does the same. `digest_to_sign` keeps the leftmost 32 bytes of
a longer input and pads a shorter one on the left; the device signs and
displays exactly those 32 bytes, so the approval still covers what is signed.
A client that hashes with SHA-1 or SHA-512 used to fail in the middle of an
operation; it is signed as on any other token. The `cryptoki` test signs a
20-byte and a 64-byte hash and verifies both for the reduced digest.
