# Trusted Terminal Profile (TTP) APDU contract

Status: implemented once, by `trusted-card::apdu`, which both the simulator
and the firmware put behind their transport. It is pinned by
`crates/trusted-card/tests/card.rs` (no simulator, no TCP, no files), and
shown from a host's point of view by the
[card-protocol story](stories/talk-to-the-card-directly.md). On hardware the
same contract rides a serial console today and CCID XfrBlock or CCID Escape
later.

AID: `F0 54 54 50 01` (5 bytes). CLA `0x80` for profile commands; SELECT
uses CLA `0x00`. All multi-byte integers are big-endian.

## Framing

ISO 7816-4 short APDU:

```
CLA INS P1 P2 [Lc data [Le]]
```

- Case 1 (4 bytes) is accepted for commands with no data.
- At most one trailing `Le` byte is accepted.
- A short or over-long `Lc` returns `6700`; the simulator does not silently
  truncate.
- Unknown INS returns `6D00`.

## Commands

### SELECT — `00 A4 04 00 Lc <AID>`

Selects the profile. Response `9000` on success, `6A82` if the AID does not
match. Selecting does not verify a PIN.

### VERIFY — `80 20 00 00 Lc <PIN padded>`

PIN bytes are terminated by `0xFF` or `0x00`. The terminal verifies the PIN
before a session is allowed to begin; the backend enforces the try counter.
Response `9000`, `63C<n>` (wrong, n tries left), or `6983` (locked).

### TT_BEGIN — `80 50 P1 P2 04 <total u32>`

- P1 = application id (`01` CA issuance, `02` digest signing, `16`
  firmware-release manifest, `17` Nostr event).
- P2 = mechanism (`01` terminal hashes the payload, `02` payload is already
  a 32-byte digest, `03` BIP340 Schnorr over secp256k1). `00` defaults to
  `01`.
- Key selection is device policy, not a host parameter: the Nostr application
  uses key 2 in the simulator; the other applications use key 1.
- data = declared total content length.

Response: `session_id u32 ‖ 9000`. A new session cancels any active one.
Status: `6A80` too large/malformed, `6A86` unsupported application/mechanism,
`6982` PIN not verified, which is also what a request finds after the
session timeout or the idle bound has ended the login
([below](#a-login-that-is-left-idle)).

### TT_CHUNK — `80 51 00 00 Lc <chunk>`

Chunk length is at most 255 bytes and must not exceed the declared total.
Response `9000`, or `6982` if not receiving, `6700` if too large.

### TT_REVIEW — `80 52 P1 00`

P1 = page number (0-based). Interprets the complete content, applies policy,
builds the authoritative payload, and returns:

```
u8 pages
‖ payload_sha256(32)
‖ [ u8 name_len ‖ name ‖ u8 value_len ‖ value ]*
‖ 9000
```

Field values are truncated to 200 bytes in the APDU response. The display
never truncates: `trusted-display` wraps every value and pages the review by
what fits on the panel, and a review opens on the display's first page.
These pages are not the pages above: which page the host reads does not move
what the user is looking at. A page beyond the end returns `6A86`. Policy
rejection returns `6985`; malformed content `6A80`; unsupported content
`6A86`. A certificate whose serial number the device's random generator
refused to give is refused with `6985` too: the request was well formed,
and the device could not act on it. Its display says `generator-refused`
and why, and the audit log says `reject:generator`.

### TT_COMMIT — `80 57 00 00`

Signs and finalizes the result. Only legal from the `Approved` state. The
terminal recomputes the approval binding, computes the authoritative digest,
asks the backend to sign, self-verifies, and stores the result.

Response `9000` on success. `6982` if not approved (including before
approval), `6985` if rejected/cancelled, `6A80` on a signing/finalize
failure.

### TT_RESULT_LEN — `80 58 00 00`

Returns `01 ‖ result_len u32 ‖ 9000` while the exact completed session is
still active. `6985` if there is no result or the session has been cleaned
up/replaced.

### TT_RESULT_CHUNK — `80 59 P1 P2`

P1P2 = big-endian offset. `Le` defaults to 256 when absent. Returns
`result[off..min(off+Le,end)] ‖ 9000`. `6A86` if `off >= result_len`,
`6985` if no result is available.

### TT_STATUS — `80 5A 00 00`

Returns `state ‖ 9000`, where state is:

| byte | state |
|---|---|
| `00` | none |
| `01` | receiving |
| `02` | reviewing |
| `03` | approved |
| `04` | signing |
| `05` | completed |
| `06` | rejected |
| `07` | cancelled |
| `08` | failed |

### TT_REJECT — `80 55 00 00`

Host-initiated rejection. The host may only say no. Response `9000`, or
`6A86` if the session is not in a rejectable state.

### TT_CANCEL — `80 56 00 00`

Host-initiated cancellation. The host may only cancel. Response `9000`, or
`6A86` if not cancellable.

### TT_PUBKEY — `80 5B P1 00`

P1 = key id. Returns a device public key:

```
alg ‖ point ‖ 9000
```

| alg | key | point |
|---|---|---|
| `01` | P-256 | the 65-byte uncompressed point |
| `02` | secp256k1 | the 32-byte x-only coordinate |

The profile must be selected; the PIN is not. Public keys are public (they
are in every certificate and every event the device signs), and a host needs
them to build a request. Reading one changes nothing and signs nothing.
`6A86` for an unknown key, `6A80` with data or any other P2.

### TT_DEAUTH — `80 5C 00 00`

The host ends its own login, as a PKCS#11 module does at `C_Logout`. It can
only make the terminal more closed: the session in progress, any result and
the PIN state are gone, and the display leaves the review. It is the same as
a cleanup, and it is recorded in the audit log. Response `9000`; `6A80` with
data, P1 or P2 set.

## Nostr event flow

```
SELECT
VERIFY
TT_BEGIN  P1=17 P2=03  total=<unsigned event JSON length>
TT_CHUNK  <unsigned event JSON>
TT_REVIEW             -> review: kind, author, tags, full content, event ID
(local console/touch) approve
TT_COMMIT             -> 9000
TT_RESULT_LEN         -> 64
TT_RESULT_CHUNK       -> BIP340 Schnorr signature over the event ID
```

The event object must contain exactly `pubkey`, `created_at`, `kind`,
`tags`, and `content`. `id` and `sig` are rejected. The device computes the
NIP-01 event ID, checks `pubkey` against the device key, and applies the
configured `NostrPolicy`. The host adds `id` and `sig` and broadcasts.

## Firmware manifest flow

```
SELECT
VERIFY
TT_BEGIN  P1=16 P2=01  total=<manifest length>
TT_CHUNK  <canonical manifest>
TT_REVIEW             -> SEMANTIC review (manifest only; image not seen)
(local console/touch) approve
TT_COMMIT             -> 9000
TT_RESULT_LEN         -> DER signature length
TT_RESULT_CHUNK       -> DER ECDSA signature over SHA-256(manifest)
```

Manifest v1: `SGNFW1` (6 bytes), `u16` format version = 1, `u8` target
length + ASCII target, `u8` release length + ASCII release, `u64` image
length, 32-byte image SHA-256, `u64` anti-rollback counter. All integers
big-endian. The bootloader must verify the image hash and enforce the
counter.

## Digest flow

```
SELECT
VERIFY
TT_BEGIN  P1=02 P2=02  total=32
TT_CHUNK  <32-byte digest>
TT_REVIEW             -> DIGEST ONLY review
(local console/touch) approve
TT_COMMIT             -> 9000
TT_RESULT_LEN         -> 64
TT_RESULT_CHUNK       -> raw r||s (64 bytes)
```

The signature is over the supplied digest. It is **not** a signature over
`SHA256(digest)`. The review and audit label the operation as digest-only.

## Reading a public key, and logging out

```
SELECT
TT_PUBKEY  P1=01  -> 01 ‖ P-256 point ‖ 9000      (no PIN sent)
TT_PUBKEY  P1=02  -> 02 ‖ x-only coordinate ‖ 9000
... VERIFY, a request, its result ...
TT_DEAUTH          -> 9000                        (session, result and PIN gone)
```

`trusted-client` reads the Nostr key this way before it builds an event, and
the PKCS#11 module reads the CA key this way when it starts.

## A login that is left idle

A login does not outlive its host. The device counts, on its own clock, from
the `VERIFY` that made the login and from every APDU it is given since,
whatever the APDU asks for and whether or not it is well formed. When the
count passes two minutes (`IDLE_TIMEOUT_MS` in `trusted-core`, beside the
session timeout: a constant of the device, which no host parameter reaches)
and no request is open, the device ends the login itself: the PIN is gone,
one audit record says why (`expire`, with the decision `idle`; it names no
session, key or content), and the display says `idle-timeout`. The next
request that needs the PIN is refused with `6982`, as before any `VERIFY`,
until the PIN is given again. The applet stays selected, and public keys
stay readable. On the firmware the device notices on its own, within one
tick (20 ms) of the bound; in the simulator it notices when its clock is
moved (`advance-time` on its console, for tests and stories) or, at the
latest, when the next APDU arrives.

A request that is open is not idle. It is bounded by the session timeout,
two minutes from `TT_BEGIN`, wherever it is: when that passes the session
ends, with nothing left to approve, commit or fetch, and the PIN goes with
it (`expire`, `timeout`). So whichever way a host leaves a login, the login
is over within two minutes of its last APDU: by the idle bound when nothing
is open, by the session's bound when something is. The card checks both
before it answers an APDU, and the firmware's tick checks both without
being asked, so the simulator's card and the firmware's answer alike.

The story is [A login does not outlive its host](stories/lock-an-idle-login.md).

## Security properties

- No APPROVE APDU exists; approval is a local UI event.
- Reject/cancel are terminal; they never produce a signature.
- The approval binding covers app, key, mechanism, content hash, and the
  authoritative payload. A changed request requires fresh approval.
- A result is bound to the completed session; cleanup or a new session
  removes it.
- The host never supplies the signed bytes for the CA path. For the digest
  path, the host supplies a digest and the UI says so explicitly.
- What a host can read without the PIN is public: the public keys, and the
  session state (`TT_STATUS`). A device therefore shows its CA identity and
  its Nostr key to anyone who can reach the card.
- `TT_DEAUTH` is a host instruction that only closes. A host that vanishes
  without sending it does not leave the PIN verified for good: the idle
  bound ends the login
  ([above](#a-login-that-is-left-idle)). What a card does not know is
  whether the person who gave the PIN is still there while the host keeps
  sending: a host at the reader that sends anything every two minutes keeps
  the card unlocked for as long as it does.
