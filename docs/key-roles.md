# Keys and mechanisms

Status: a reading of the code as it is at commit `44a4c2c`. Every row cites
the lines that make it true; a reference that has moved means the row must
be read again. On 2026-12-30, with the checked read of the generator
([#32](https://github.com/Amperstrand/signer/issues/32)), the references
were moved to where those lines stand, and the rows whose facts changed
say so: the simulator's and the firmware's key are made through
`SoftwareBackend::from_generator_with_pin`, the first record of a log is
the key's, and a serial number the generator refused is refused with
`6985`. The page adds no behaviour and plans none. It is the first
step of [issue #12](https://github.com/Amperstrand/signer/issues/12); the
plans are in [the roadmap](roadmap.md).

The page answers one question for every way a signature can be asked for:
**which key does it reach, and can that key also be reached by a request
that is only a digest?** It follows each request from the host to the one
call that signs, `SignBackend::sign`. The parts and their contracts are in
[architecture.md](architecture.md), the APDUs in [apdu.md](apdu.md), and
what is protected and what is not claimed in
[threat-model.md](threat-model.md).

Paths are from `crates/` unless they begin with `firmware/`, `scripts/`
or `docs/`.
A bare file name is in the directory of the path before it, and a bare
`:line` is in the file before it. Line numbers are `file:first-last`.

## 1. The keys, and who chooses one

The simulator holds two keys:

| key id | algorithm | label | made at |
|---|---|---|---|
| 1 | P-256 | `ca-root` | `trusted-sim/src/lib.rs:221-231`, a random scalar for each run, drawn through the checked read of the operating system's generator |
| 2 | secp256k1 | `nostr-software` | `trusted-sim/src/lib.rs:287`, a fixed test scalar |

The firmware holds one: key 1, `device-ca`, from the hardware RNG
(`firmware/stm32f469/src/device.rs:81-91`, through the checked read of
the chip's generator; the register reads under it are `board.rs`'s
`Generator`). It has no Nostr key and so no Nostr application
(`device.rs:106-117`).

The host never names a key for a signing request. `TT_BEGIN` carries an
application and a mechanism, and the card picks the key from the
application (`trusted-card/src/lib.rs:326-330`):

```rust
let key_id = if p1 == AppId::NostrEvent.code() { 2 } else { 1 };
```

So the Nostr event signs with key 2, and the three P-256 applications
sign with key 1. That is the whole of the key policy today: one line in
the APDU dispatcher, stated again under `TT_BEGIN` in
[apdu.md](apdu.md#ttbegin--80-50-p1-p2-04-total-u32).
`TT_PUBKEY` takes a key id, but it returns a public point and signs
nothing (`trusted-card/src/lib.rs:505-530`).

Each application authorizes exactly one mechanism, and `Terminal::begin`
refuses any other (`trusted-core/src/lib.rs:195-199`). The mechanisms are
`EcdsaP256Sha256` (`01`), `EcdsaP256Prehashed` (`02`) and
`SchnorrSecp256k1Sha256` (`03`) (`trusted-core/src/backend.rs:33-61`).

## 2. The gates a request passes

Every request on the card protocol passes the same gates, in this order.

1. **Login.** `TT_BEGIN` needs the profile selected and the PIN verified;
   otherwise `6982` (`trusted-card/src/lib.rs:319-321`).
2. **`Terminal::begin`** (`trusted-core/src/lib.rs:176-235`). The
   application must be registered (187-192), the mechanism known
   (193-194) and the application's own (195-199), the size within
   `MAX_CONTENT` (200-206), and the key must exist and carry `SIGN`
   (209-218). Nothing compares the key's algorithm with the mechanism,
   and nothing asks whether the key may be used for this application.
3. **`Application::review(content, key_id, …)`**
   (`trusted-core/src/app.rs:39-45`). All four implementations ignore
   `key_id`: `DigestApplication` (`app.rs:71`), `CaApplication`
   (`trusted-ca/src/lib.rs:917`), `FirmwareManifestApplication`
   (`trusted-firmware/src/lib.rs:212`) and `NostrApplication`
   (`trusted-nostr/src/app.rs:76`). Their policy is about the content.
4. **`Terminal::approve`** (`trusted-core/src/lib.rs:372-405`). The
   session must be in `Reviewing` and the backend must report the PIN as
   verified. The approval is bound to app, key id, mechanism, content
   hash and payload (`trusted-core/src/authz.rs:135-149`).
5. **`Terminal::sign`** (`trusted-core/src/lib.rs:439-542`). It recomputes
   the binding and fails on a difference (465-472), makes the digest
   (478-498), and calls the backend (499-503). It holds the app, the key
   and the mechanism at that point, and applies no rule to them.
6. **`SignBackend::sign(key_id, digest)`**
   (`trusted-core/src/backend.rs:138-139`). It takes no application and no
   mechanism. `Terminal::sign` calls it with the same shape of arguments
   for `EcdsaP256Sha256` and for `EcdsaP256Prehashed`
   (`trusted-core/src/lib.rs:499-502`). A backend checks the PIN and the
   key id, then signs (`trusted-backend/src/software.rs:185-204`,
   `virtual_card.rs:168-191`, `multi.rs:81-85`).

After gate 2, nothing between a request and the backend is told what the
key is for.

## 3. The matrix

One row per way to ask. The first table is the request; the second is what
stops it and what approves it.

### 3.1 The request

| # | Entry point | Application (`AppId`, P1) | Key | Mechanism (P2) | Coverage | The 32 bytes the backend signs |
|---|---|---|---|---|---|---|
| 1 | `signer-cli digest --hash H` (`signer-cli/src/main.rs:472-530`) | `RawDigest` (`02`) | key 1, the P-256 CA key | `EcdsaP256Prehashed` (`02`) | DIGEST ONLY | `H`, the host's 32 bytes |
| 2 | `signer-cli nostr sign` (`main.rs:329-413`) | `NostrEvent` (`17`) | key 2, the Nostr key | `SchnorrSecp256k1Sha256` (`03`) | content-aware | the event ID: SHA-256 of the canonical unsigned event, computed on the device |
| 3 | `signer-cli ca issue` (`main.rs:472-530`) | `CaIssuance` (`01`) | key 1 | `EcdsaP256Sha256` (`01`) | content-aware | SHA-256 of the TBSCertificate the device built |
| 4 | PKCS#11 `CKM_ECDSA` (`C_SignInit`, `C_Sign`) | `RawDigest` (`02`) | key 1, the token's `ca-root` | `CKM_ECDSA`; on the device `EcdsaP256Prehashed` (`02`) | DIGEST ONLY on the device; the module shows nothing | the caller's data: its leftmost 32 bytes, or fewer bytes padded on the left with zeros |
| 5 | APDU digest flow, `TT_BEGIN P1=02 P2=02` | `RawDigest` (`02`) | key 1 | `EcdsaP256Prehashed` (`02`) | DIGEST ONLY | the 32 chunk bytes, unchanged |
| 6 | APDU CA issuance, `TT_BEGIN P1=01` with `P2=01` or `00` | `CaIssuance` (`01`) | key 1 | `EcdsaP256Sha256` (`01`) | content-aware | SHA-256 of the TBS |
| 7 | APDU firmware manifest, `TT_BEGIN P1=16 P2=01` | `FirmwareManifest` (`16`) | key 1 | `EcdsaP256Sha256` (`01`) | the manifest, not the image (Semantic) | SHA-256 of the manifest the device parsed |
| 8 | APDU Nostr event, `TT_BEGIN P1=17 P2=03` | `NostrEvent` (`17`) | key 2 | `SchnorrSecp256k1Sha256` (`03`) | content-aware | the event ID |
| 9 | The firmware's console, `A <APDU hex>` | rows 5, 6 and 7 | key 1, `device-ca` | as rows 5, 6 and 7 | as rows 5, 6 and 7 | as rows 5, 6 and 7 |
| 10 | `scripts/trusted/demo_cert_issue.py`, scenarios 1, 10, 14 and 15 | `CaIssuance`, `RawDigest`, `FirmwareManifest`, `NostrEvent` | key 1, key 1, key 1, key 2 | `01`, `02`, `01`, `03` | as rows 6, 5, 7 and 8 | as rows 6, 5, 7 and 8 |
| 11 | The simulator's root certificate, made when the simulator starts | none: no application, no `Terminal` | key 1 | none: `backend.sign` is called directly | not reviewed | SHA-256 of a root TBS the simulator builds |

Where each row's facts come from:

- **Row 1.** The command is documented as "Sign a 32-byte digest with the
  HSM key" (`signer-cli/src/main.rs:55`). It calls
  `CardClient::digest_review` (`main.rs:544`), which submits
  `APP_RAW_DIGEST` with `MECH_ECDSA_PREHASHED`
  (`trusted-client/src/lib.rs:297-304`). The CLI says which key that is:
  "The device's digest key is its P-256 CA key", and it verifies the
  signature with public key 1 (`signer-cli/src/main.rs:557-567`).
- **Row 2.** `card.submit(APP_NOSTR_EVENT, MECH_SCHNORR_BIP340, …)`
  (`main.rs:346-347`), after reading public key 2 off the device
  (`main.rs:341`). The event ID is computed in `parse_unsigned`
  (`trusted-nostr/src/event.rs:154`) and is the payload
  (`trusted-nostr/src/app.rs:133-136`).
- **Row 3.** `card.submit(APP_CA_ISSUANCE, MECH_ECDSA_SHA256, &csr)`
  (`signer-cli/src/main.rs:483-484`). The TBS is built in `CaApplication::review`
  (`trusted-ca/src/lib.rs:957-989`) and is the payload (`:1026`).
- **Row 4.** The token offers one mechanism, `CKM_ECDSA`, with `CKF_SIGN`
  (`trusted-pkcs11/src/functions.rs:43-44`). `SignerPrivateKey::sign`
  accepts ECDSA only (`trusted-pkcs11/src/backend.rs:136-141`) and cuts the
  data to 32 bytes (`:160-168`). `sign_on_device` runs the digest flow on
  the card (`trusted-pkcs11/src/adapter.rs:409-423`). The module reads
  public key 1 from the device and refuses to start unless it is the key
  of the root certificate (`adapter.rs:224-229`).
- **Rows 5 to 8.** `TT_BEGIN` (`trusted-card/src/lib.rs:316-344`), the
  flows in [apdu.md](apdu.md). The digest payload is the content
  (`trusted-core/src/app.rs:100`); the manifest payload is the content
  (`trusted-firmware/src/lib.rs:242`); in both the terminal hashes it or
  checks its length (`trusted-core/src/lib.rs:478-498`). The manifest's
  `image_sha256` is a field of the manifest, shown on the review
  (`trusted-firmware/src/lib.rs:221`); the device does not sign it on its
  own.
- **Row 9.** One dispatcher answers both transports:
  `trusted_card::apdu` (`trusted-card/src/lib.rs:252`), called by the
  firmware's console (`firmware/stm32f469/src/protocol.rs:215`) and by the
  simulator's TCP surface (`trusted-sim/src/lib.rs:36`, `:585`). The
  firmware's device registers the three applications that need no Nostr
  key (`trusted-card/src/lib.rs:56-60`,
  `firmware/stm32f469/src/device.rs:106-117`); a Nostr request there is
  `6A86` (`firmware/stm32f469/src/protocol.rs:780-785`). No CLI command
  and no PKCS#11 mechanism asks for the manifest application: the demo
  does, and so does a card test (`trusted-card/tests/card.rs:56-77`).
- **Row 10.** Scenario 1 sends `p1=0x01` (`scripts/trusted/demo_cert_issue.py:220`);
  scenario 10 `p1=0x02, p2=0x02` (`:406`) and verifies the signature with
  the CA root's public key (`:427-434`); scenario 14 `p1=0x16, p2=0x01`
  (`:467`), verified the same way (`:490-494`); scenario 15
  `p1=0x17, p2=0x03` (`:522`). `scripts/trusted/soak_sim.py:37` repeats
  the digest `TT_BEGIN`.
- **Row 11.** `Sim::new_with_options` imports key 1, verifies the PIN on
  the backend, builds a root TBS and calls `backend.sign(1, &digest)`
  (`trusted-sim/src/lib.rs:218-276`). The terminal that becomes the card
  is made afterwards (`:296-310`), and the first record it writes is the
  key's (`:313`): the generator, its resets, the continuous test.

### 3.2 What stops it, and what approves it

| # | Can the same key be reached by an opaque digest today? | What refuses, and where | Approval |
|---|---|---|---|
| 1 | It **is** that request, on key 1 | A hash that is not 32 bytes (`signer-cli/src/main.rs:538-540`); a session without the PIN (`trusted-card/src/lib.rs:319-321`); content that is not 32 bytes (`trusted-core/src/app.rs:75-79`). Nothing refuses the CA key for this use. | Needed. The CLI sends the console's `approve` (`signer-cli/src/main.rs:549`), which is `Card::approve` (`trusted-card/src/lib.rs:163-169`) and then `Terminal::approve` (`trusted-core/src/lib.rs:372-405`). |
| 2 | No. The digest application is bound to key 1 (`trusted-card/src/lib.rs:329`), and key 2's backend refuses `sign` (`trusted-nostr/src/software.rs:107-109`) | An `id` or `sig` in the event (`signer-cli/src/main.rs:311-313`, `trusted-nostr/src/event.rs:69`); a `pubkey` other than the device key, on the CLI (`signer-cli/src/main.rs:320-325`) and on the device (`trusted-nostr/src/app.rs:81-85`); `NostrPolicy::check` (`trusted-nostr/src/policy.rs:70-116`) | Needed. The console's `approve` (`signer-cli/src/main.rs:358`); the same binding. |
| 3 | Yes: key 1, by rows 1, 4 and 5 | The CSR: structure, algorithms, P-256 only, proof of possession (`trusted-ca/src/lib.rs:599-850`); a subject that is not exactly one CN that is a valid DNS name (`:418-450`); a CN or SAN outside the allowed suffix (`:928-932`, `:938-942`); no SAN (`:933-937`); a `keyUsage` other than `digitalSignature` (`:943-950`) | Needed. The console's `approve` (`signer-cli/src/main.rs:495`); the same binding. |
| 4 | It **is** that request, on key 1 | Any mechanism but `CKM_ECDSA` (`trusted-pkcs11/src/functions.rs:243`, `trusted-pkcs11/src/backend.rs:137-139`); `C_SignInit` without a login (`functions.rs:467-469`); a login that is not the device PIN (`trusted-pkcs11/src/adapter.rs:275-303`); a result that is not 64 bytes (`adapter.rs:419-421`). A device refusal ends the login (`adapter.rs:395-399`). Key generation is refused (`trusted-pkcs11/src/backend.rs:114-120`). | None by a person. The module starts the simulator with automatic approval (`adapter.rs:151-153`, `:175`), or attaches to one already running (`:155-171`), which has to approve by itself: started with `--auto-approve`, as [cli.md](cli.md#one-identity-across-commands) shows. On the device the approval is still made and bound, by `TT_REVIEW` under the `test-auto-approve` feature (`trusted-card/src/lib.rs:385-388`). |
| 5 | It **is** that request, on key 1 | A malformed APDU, `6E00` or `6700` (`trusted-card/src/lib.rs:253-279`); the gates of `Terminal::begin` (`trusted-core/src/lib.rs:187-218`); a review refused with `6A80`, `6A86` or `6985` (`trusted-card/src/lib.rs:568-577`; a serial number the generator refused
  is `6985` too); `TT_COMMIT` before approval, `6982` (`:416-421`). Nothing refuses the CA key for this use. | Needed, and local only: `Card::approve` (`:163-169`), called by the simulator's console (`trusted-sim/src/lib.rs:367`) or by a tap on the firmware (`firmware/stm32f469/src/protocol.rs:171-176`). The binding is `trusted-core/src/authz.rs:135-149`, recomputed in `Terminal::sign` (`trusted-core/src/lib.rs:465-472`). |
| 6 | Yes: key 1, by rows 1, 4 and 5 | As row 3 | As row 5 |
| 7 | Yes: key 1, by rows 1, 4 and 5 | A bad magic or version (`trusted-firmware/src/lib.rs:113-119`); a field out of bounds (`:121-145`); trailing bytes (`:152-154`); a target not allowed (`:156-158`); an image length outside policy (`:159-163`); a counter below the floor (`:164-168`). Nothing refuses the CA key for this use. | As row 5 |
| 8 | No, for the two reasons in row 2 | As row 2; and `6A86` on a device with no Nostr key (`firmware/stm32f469/src/protocol.rs:780-785`) | As row 5 |
| 9 | Yes, on the firmware's only key | As rows 5, 6 and 7 | Needed. A tap: `Console::tick` → `touch` → `local` (`firmware/stm32f469/src/protocol.rs:154-199`), from `board.rs:396`. The console has no approve line; its `T` lines exist only with `test-touch` (`protocol.rs:21-27`, `:260-277`). |
| 10 | Yes: scenarios 10 and 14 are signed by the CA key, and the demo checks that | As rows 5 to 8; the demo also checks that `0x54` is `6D00` (`scripts/trusted/demo_cert_issue.py:448-449`) | The console's `approve` (`demo_cert_issue.py:415`, `:478`) |
| 11 | Not through this entry; key 1 is, by rows 1, 4 and 5 | Nothing: it is not a request | None. No terminal exists, no audit record is written, and the backend's login is dropped at once (`trusted-sim/src/lib.rs:276`). |

The user stories and the integration tests ask through the same entries:
`signer-stories` submits `APP_RAW_DIGEST` with `MECH_ECDSA_PREHASHED`
(`signer-stories/src/steps.rs:380`, `:527-528`), and the card tests drive
the raw APDUs (`trusted-card/tests/card.rs`). They add no way to ask.

What the tree asserts about key 1 today:

- `digest_signing_is_bound_to_approval_and_session` verifies the digest
  flow's signature with key 1 (`trusted-card/tests/card.rs:15`), and
  `the_audit_log_is_valid_json_on_every_line` expects its record to say
  `key_id` 1 (`:405`).
- `signer-cli digest` verifies with public key 1
  (`signer-cli/src/main.rs:557-567`).
- The demo verifies scenarios 10 and 14 with the CA root's public key
  (`scripts/trusted/demo_cert_issue.py:427-434`, `:490-494`).

## 4. Does any path bypass `Terminal`?

No host path does. One device-local call does, and it is not reachable
from outside.

- **Both transports reach one dispatcher.** The simulator's TCP surface
  and the firmware's console both call `trusted_card::apdu`
  (`trusted-sim/src/lib.rs:36`, `:585`;
  `firmware/stm32f469/src/protocol.rs:215`). It touches the backend only
  through the terminal: `verify_pin`, `begin`, `chunk`, `review`,
  `sign_and_result`, `reject`, `cancel` and `deauthenticate`
  (`trusted-card/src/lib.rs:301`, `:330`, `:347`, `:361`, `:422`, `:489`,
  `:500`, `:542`), plus the read-only `terminal.backend()` for `TT_PUBKEY`
  and the idle screen's key list (`:518-522`, `:228-247`).
- **Where `SignBackend::sign` and `sign_schnorr` are called.** In code
  that is not a test, in three places: `Terminal::sign`
  (`trusted-core/src/lib.rs:501`, `:503`), the simulator's bootstrap
  (`trusted-sim/src/lib.rs:271`), and `MultiBackend`, which forwards a
  call to the backend that owns the key
  (`trusted-backend/src/multi.rs:81-91`). Every other call is inside a
  `#[cfg(test)]` module or a `tests/` directory.
- **The bootstrap** (row 11). It runs once, when the simulator process
  starts, before the card exists. It signs a root certificate the
  simulator builds itself, with a key it made on the line before. The
  TCP surface and the console are not serving yet. It drops the backend's
  login so that the first host session has to verify the PIN
  (`trusted-sim/src/lib.rs:273-276`). The firmware has no bootstrap: its
  device has no root certificate (`firmware/stm32f469/src/device.rs:75-119`).
- **Two accessors could carry such a path, and nothing calls them.**
  `Terminal::backend_mut` returns the backend as `&mut`
  (`trusted-core/src/lib.rs:649-652`), and `Console::card_mut` returns the
  card (`firmware/stm32f469/src/protocol.rs:124-126`). A search of the
  tree for `backend_mut` finds only its definition, and a search for
  `card_mut()` finds none. `Card.terminal` is public
  (`trusted-card/src/lib.rs:74`).

## 5. What this means for #12

Stated as facts about this tree. What to do about them is #12's to decide;
its acceptance criteria are on
[the issue](https://github.com/Amperstrand/signer/issues/12).

**Key 1 has three roles.** It is the CA key (rows 3 and 6), the key that
signs an opaque digest (rows 1, 4 and 5) and the release-manifest key
(rows 7 and 9). On the firmware it is the only key, so there is no other
key a role could name (`firmware/stm32f469/src/device.rs:82`).

**The CA key is reachable by an opaque-digest request today.** Four
entries do it: `signer-cli digest`, `CKM_ECDSA`, the digest APDU and the
demo's scenario 10. Between the request and the signature stand the PIN,
a local approval, and a review that says DIGEST ONLY and names the key as
"id 1, sha256 …", eight bytes of its fingerprint
(`trusted-core/src/lib.rs:290-303`), with the digest in hexadecimal
(`trusted-core/src/app.rs:80-87`). Through PKCS#11 there is no person in
that chain at all (row 4).

**No code decides whether a key suits an application.** The decision is
the one line quoted in §1, and it is made before the terminal is asked.
After it, `Terminal::begin` checks that the key exists and can sign
(`trusted-core/src/lib.rs:207-218`), every application ignores the key id
(§2, gate 3), and the backend is not told the application or the
mechanism (§2, gate 6). `Terminal::sign` has all three in hand when it
calls the backend (`trusted-core/src/lib.rs:443-464`) and has no rule to
apply to them.

The threat model states an invariant for this: "Never let host-supplied
bytes become the CA signing digest" ([threat-model.md](threat-model.md#5-design-invariants)).
Rows 1, 4 and 5 are host-supplied bytes signed by key 1, labelled as such.

**Combinations a device-owned key-role policy would deny, allowed today:**

| Combination | Where it is allowed |
|---|---|
| the CA key, as a digest-signing key | `trusted-card/src/lib.rs:329` (every application but Nostr is key 1); rows 1, 4, 5 |
| the CA key, as a firmware-release key | the same line; rows 7, 9 |

**Not reachable today, and not prevented by code:**

- A certificate or a manifest signed by a P-256 key other than
  `CaIdentity.key_id`. No transport passes a key id, and no terminal in
  the tree holds two P-256 keys. But `Terminal::begin` accepts any key
  that can sign, `CaApplication::review` ignores the key id
  (`trusted-ca/src/lib.rs:917`) while it puts `identity.ski` into the
  certificate (`:967-968`), and `CaIdentity.key_id` is read nowhere: a
  search of the tree for `identity.key_id` finds no line. The field is
  only set (`trusted-sim/src/lib.rs:244`, `firmware/stm32f469/src/device.rs:103`).
- A Nostr event signed by a secp256k1 key other than the device's Nostr
  key. `NostrApplication::review` checks the event's `pubkey` against
  `expected_pubkey` (`trusted-nostr/src/app.rs:81-85`) and not against the
  session's key. The card always passes key 2, and the simulator holds one
  secp256k1 key.
- Key 2 by the digest application: refused twice, by the line in §1 and
  by `NostrSoftwareBackend::sign` (`trusted-nostr/src/software.rs:107-109`).
  The Satochip adapter refuses the same way
  (`trusted-satochip/src/backend.rs:92-94`); it is wired into no terminal
  in this tree.
- A P-256 application with the secp256k1 key, or the reverse. No
  transport can name the key, so this cannot arise today. Were it to, the
  terminal would approve it and only the backend would refuse, after the
  approval: `SoftwareBackend` and `VirtualCardBackend` do not implement
  `sign_schnorr`, so the trait's default refuses
  (`trusted-core/src/backend.rs:152-158`).

**Closed, and exercised by no test in the tree.** A mechanism other than
the application's own is refused at `Terminal::begin`
(`trusted-core/src/lib.rs:195-199`). Every `TT_BEGIN` in the tests, the
stories and the demo names the application's own mechanism, so no test
asks for that refusal. The same holds for a key without `SIGN`
(`:216-218`): no key in the tree lacks it. Every backend's `discover`
answers `SIGN`, for example `trusted-backend/src/software.rs:126`.

**What the tree already has for #12's regression list.** `MockBackend`
records every `sign` with its key id and its digest
(`trusted-backend/src/mock.rs:128-129`). `trusted-core/tests/terminal.rs`
covers no signature before approval (`:336`), reject and cancel never
signing (`:360-379`), a cleanup that ends the login (`:381-394`), a
timeout (`:396-409`), a public key that cannot be had (`:411-425`), a
self-verification that fails (`:427-446`) and a backend that fails
(`:448-468`); and that a device's first record says how its key was made
(`:248-313`). `trusted-core/src/authz.rs` covers a binding that changes
with any one of its five parts (`:156-225`). No test asks for the CA key
with the digest application and expects a refusal: the tree expects the
opposite (§3.2).

## 6. Review and display limits, as inputs to #12

The threat model's [explicit gaps](threat-model.md#4-explicit-gaps) name
these. Each is stated here with the code that makes it so.

- **The host chooses the moment.** The host says when a request arrives,
  so it can change what the display shows just before a person begins a
  tap, and the tap then answers the new page (`docs/threat-model.md:103-108`).
  `TT_BEGIN` ends any session and wipes it (`trusted-core/src/lib.rs:183-186`)
  but sets no screen (`trusted-card/src/lib.rs:331-337`); `TT_REVIEW` puts
  the new review on the display, on its first page (`:375-382`). `Pointer`
  covers only a finger that was already down: it taps nothing if the page
  changed under it (`trusted-display/src/lib.rs:432-437`, `:471-477`).
  In the window between the two APDUs the display shows the previous
  request, and a tap on approve fails closed, because the terminal is
  receiving and not reviewing (`trusted-core/src/lib.rs:375-377`).
- **No page has to have been shown.** `Terminal::approve` checks the
  session state and the PIN (`trusted-core/src/lib.rs:372-388`); it does
  not know about the display, and `Card::approve` does not look at it
  (`trusted-card/src/lib.rs:163-169`). Approval is available as soon as a
  review has been interpreted.
- **Approve is on every page.** A review gives every page the same
  actions (`trusted-display/src/lib.rs:297`, `:339-347`), and a touch on
  the approve button is `Action::Approve` on any of them (`:406-411`). A
  person can approve from the first page; the footer says `page 1/2`
  (`:648-650`). Nothing measures how long a page was shown.
- **Truncation, in two places.** The APDU response cuts a field value to
  200 bytes and marks it `…` (`trusted-card/src/lib.rs:401-408`): that is
  what a host reads. The display never cuts; it wraps every value and
  pages the review by what fits (`trusted-display/src/lib.rs:153-160`,
  `:380-403`). What the host reads and what the person sees are two
  renderings of one review, and the host's pages are not the display's
  (`trusted-ui/src/lib.rs:22-24`).
- **A character the panel cannot draw is a `?`.** The display shows
  printable ASCII and replaces anything else, visible but unreadable
  (`trusted-display/src/lib.rs:139-151`). The Nostr parser admits every
  character but controls and bidi controls (`trusted-nostr/src/event.rs:50-59`),
  and the event's tags and content are displayed (`trusted-nostr/src/app.rs:94-118`).
  The issued certificate signs no free text: its subject is one CN that
  is a valid DNS name (`trusted-ca/src/lib.rs:381-414`), its SANs are DNS
  names under the same rule (`:852-870`), and the rest is fixed by the
  profile (`:957-989`). The manifest's `target` and `release` must be
  printable ASCII (`trusted-firmware/src/lib.rs:91-93`, `:128-132`,
  `:141-145`). Look-alike ASCII characters are not marked
  (`docs/threat-model.md:95-99`).
