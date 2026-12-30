# Secure messaging on the card surface (design note)

Status: **design note**. Nothing on this page is built: the PIN travels in
plain text today, no key is exchanged, nothing is wrapped, and no policy
refuses a plaintext command. The page describes what *would be* and says so
throughout; what *is* is cited to the code and the pages that own it. It is
the design that [#42](https://github.com/Amperstrand/signer/issues/42) asks
for before a simulator lane. Any change to the APDU contract is
[apdu.md](apdu.md)'s to state; this page does not state it. No hardware is
used without an owner-authorized window ([labgrid.md](labgrid.md)).

## 1. What is

- **The surface is plaintext.** `VERIFY — 80 20 00 00 Lc <PIN padded>`
  carries the PIN in the data field, "terminated by `0xFF` or `0x00`"
  ([apdu.md](apdu.md#verify--80-20-00-00-lc-pin-padded)). The same bytes
  ride the simulator's TCP surface and the firmware's serial console, and
  will ride CCID ([apdu.md](apdu.md); the firmware's README). The threat
  model's gaps say so: "The APDU surface is plaintext; no secure messaging
  yet" ([threat-model.md, §4](threat-model.md#4-explicit-gaps)), and its
  backlog asks for "Secure messaging (SCP02-style or ECDH+AES)"
  ([§6](threat-model.md#6-hardware-hardening-backlog)).
- **One dispatcher.** `trusted_card::apdu` answers both transports
  ([apdu.md](apdu.md); [key-roles.md,
  §4](key-roles.md#4-does-any-path-bypass-terminal)). The approval binding
  is `SHA-256("TTP-APPROVE-v1" ‖ app ‖ key ‖ mechanism ‖ content_hash ‖
  payload_len ‖ payload)`, made and recomputed inside the device over the
  plaintext request ([architecture.md, §3](architecture.md#3-session-lifecycle)).
- **What the device has.** P-256 in software: `p256` 0.14.0, with the
  features `ecdsa` and `alloc` in every manifest that names it, and its
  `ecdh` feature off. In `Cargo.lock` (read on 2026-12-30): `elliptic-curve`
  0.14.3, `sec1` 0.8.1, `sha2` 0.11.3, `crypto-common` 0.2.2, `zeroize`
  1.9.2, `subtle` 2.6.1, and `hmac` 0.13.0, which the tree has only through
  `rfc6979`, the deterministic ECDSA nonce. **There is no AES, no GCM, no
  GHASH and no ChaCha20-Poly1305 in `Cargo.lock`**; the only match for
  "chacha" is `rand_chacha`, a generator. The chip adds nothing: Table 2 of
  the STM32F469xx datasheet (DS11189 Rev 8) names no cryptographic
  processor, so AES-GCM would be software on the board, as P-256 is. The
  device's random generator is read through one checked wrapper
  ([architecture.md, §6.1](architecture.md#61-where-a-devices-key-comes-from)).
- **Not this page.** When the backend is a card, the card's channel is the
  card's: the Satochip commands "run inside the secure channel", the client
  checks the authentikey, and channel loss has its status words
  ([satochip-nostr.md](satochip-nostr.md#apdu-contract)). That is the
  device-to-card wire. This page is the host-to-device wire.

## 2. The design, settled against specifications

### 2.1 The keys: ECDH ephemeral, bound to the channel's session id

- **The scheme** is the (Cofactor) Ephemeral Unified Model, C(2e, 0s, ECC
  CDH), of NIST SP 800-56A Rev 3 §6.1.2.2: each party generates an
  ephemeral key pair, sends its public key, verifies the received one,
  computes the shared secret with the ECC CDH primitive (§5.7.1.2), destroys
  its ephemeral private key, and derives keying material (§5.8.1).
- **Validation of the host's key.** For an approved curve, a recipient may
  rest on a partial public-key validation (§5.6.2.2.2): not the identity,
  coordinates in range, on the curve (§5.6.2.3.4). In this tree
  `PublicKey::from_sec1_bytes` errors if the bytes are "not a valid SEC1
  encoding of an elliptic curve point" or "the decoded curve point is the
  additive identity" (`elliptic-curve` 0.14.3, `public_key.rs`). That the
  encoding check includes the curve equation is the crate's to confirm in
  review, not this page's to assert. **Unverified.**
- **The ephemeral keys are ephemeral.** "An ephemeral private key shall be
  used in exactly one key-establishment transaction ... destroyed as soon
  as possible ... shall not be backed up or archived" (§5.6.3.3).
  `EphemeralSecret` is zeroized on drop (`elliptic-curve` 0.14.3,
  `ecdh.rs`). The device's comes from the checked generator, never from a
  host value; the CA key is not touched, and no signing path is involved.
- **The derivation** is the two-step one, extraction then expansion
  (§5.8.2.2; NIST SP 800-56C Rev 2 §5, in which "a salt value is required to
  be included as part of the input"), with HKDF: "[RFC 5869] specifies a
  version of the above extraction-then-expansion key-derivation procedure
  using HMAC for both the extraction and expansion steps" (SP 800-56C Rev
  2, §4). The raw shared secret is "NOT UNIFORMLY RANDOM!" and "should not
  be used directly as a cryptographic key" (the crate's own warning);
  `SharedSecret::extract` is the HKDF's extract.
- **Bound to the session id.** The signing session's id (a `u32` returned by
  `TT_BEGIN`, [apdu.md](apdu.md#ttbegin--80-50-p1-p2-04-total-u32)) is made
  *after* `VERIFY`, and `VERIFY` is the first thing to protect. So the
  channel has a session id of its own, a `u32` the device draws from the
  checked generator at the handshake, and the keys are bound to it: HKDF's
  salt is the id, and its context is the id, the host's ephemeral public key
  and the device's, with a label naming the profile and the version
  (§5.8.2.2: a Label that "identifies the purpose", and Context "relating to
  the derived keying material"). Two devices, or two handshakes, never share
  keys. Every signing session afterwards rides inside the channel; its own
  id travels within it, and its approval binding is computed as today.
- **Not authenticated, by construction.** Of C(2e, 0s) schemes: "these
  schemes, by themselves, offer no assurance to either party of the accuracy
  of any identifier ... The use of C(2e, 0s) schemes may be appropriate in
  applications where any trusted association ... is enforced by methods
  external to the scheme" (§7.2), and "key confirmation is not incorporated
  for the C(2e, 0s) key-agreement schemes" (§6.1.2.3). The crate says it
  plainly: without a further authentication step, ephemeral Diffie-Hellman
  "is trivially vulnerable to man-in-the-middle attacks". So the channel
  protects against a listener and a corrupting wire. A man in the middle
  runs one handshake with the host and another with the device, and reads
  the PIN; what such a person could already do without the channel, send
  requests, is unchanged. §5 is the external method a person can apply.
- **Why not a static key.** The one-pass unified model, with the device's
  CA key as its static key, would authenticate the device to a host that
  holds the CA public key. It would use a signing key for key agreement,
  which the backend may refuse (the applet survey gives IsoApplet "ECDSA
  P-256 (off-card hash)" only: [prior-art.md,
  §3](prior-art.md#3-javacard-applets-for-non-extractable-p-256-on-j3r180j3r200)),
  and it would still say nothing of the host to the device. It waits for
  milestone 2 and a key whose policy allows it. §6 asks.

### 2.2 The wrapper: AES-GCM, one key each way

- **The mode and its bounds.** GCM takes a plaintext, additional
  authenticated data and an IV, all byte strings; "len(P) ≤ 2^39−256",
  "len(A) ≤ 2^64−1", "1 ≤ len(IV) ≤ 2^64−1" (NIST SP 800-38D §5.2.1.1).
  "For IVs, it is recommended that implementations restrict support to the
  length of 96 bits" (ibid.). Of the tag lengths, "a single, fixed value for
  t from among the supported choices shall be associated with each key"
  (§5.2.1.2).
- **Chosen:** AES-128-GCM, a 128-bit tag, 96-bit IVs, and **two keys**,
  `K_cmd` for host-to-device and `K_rsp` for device-to-host, both from the
  one derivation. Each direction then has its own key and its own count of
  invocations, and no IV is ever shared between them.
- **The IVs** follow the deterministic construction (§8.2.1): "the leading
  (i.e., leftmost) 32 bits of the IV hold the fixed field; and ... the
  trailing (i.e., rightmost) 64 bits hold the invocation field", a counter
  that "increments upon each invocation". The same section allows that "the
  entire fixed field may consist of arbitrary bits when there is only one
  context to identify, such as when a fresh key is limited to a single
  session of a communications protocol", which is this design's case, with
  fresh keys per channel ("Any GCM key ... shall, with high probability, be
  fresh": §8.1). The 2^32 limit of §8.3 does not apply: it binds
  implementations that do not "only use 96-bit IVs that are generated by
  the deterministic construction".
- **A command, wrapped.** The header `CLA INS P1 P2 Le` stays in the clear
  and is the AAD, so the dispatcher can route by `INS` and any change to
  the header fails the tag. The data field is the ciphertext; the tag
  follows it. A response is the mirror: its data encrypted under `K_rsp`,
  its status word `SW1 SW2` as AAD. The profile is a request and a reply,
  one line at a time (the firmware's README), so each direction's counter
  is the next integer: a replayed command carries a counter the device has
  passed, its tag fails, and it changes nothing.
- **The class byte.** GlobalPlatform's Card Specification v2.3.1 (Public
  Release), Table 11-11, codes bits b4 and b3 of the first interindustry
  class byte: `00` no secure messaging; `01` GlobalPlatform proprietary;
  `10` "Secure messaging – ISO/IEC 7816 standard, command header not
  processed (no C-MAC)"; `11` "... command header authenticated (C-MAC)"
  (§11.1.4.1). This profile's CLA is `0x80`, its own; a wrapped command
  would carry `0x8C`, b4b3 = `11`, the coding for a header that is
  authenticated and in the clear. It is a convention adopted, not a
  compliance: the profile's AID, instructions and status words are its own,
  and none of GlobalPlatform's protocols is implemented.
  **Unverified against ISO 7816-4 itself**, which was not read; the table
  quotes it.
- **What the smart-card world does.** GlobalPlatform's security levels are
  the four bits C_DECRYPTION, C_MAC, R_ENCRYPTION and R_MAC (§10.6, Table
  10-1); this design's level is all four, fixed, and no host chooses less.
  Its SCP02 is "Deprecated" (§10.7) and keyed with DES (Annex E, "DES
  Session Keys"); its SCP03 "uses AES rather than DES" and is defined in an
  amendment that was not read here (**unverified**).
- **Sizes.** A short APDU's data is at most 255 bytes, and the profile's
  chunks are at most that
  ([apdu.md](apdu.md#ttchunk--80-51-00-00-lc-chunk)), so one invocation
  protects one field. Nothing streams.

### 2.3 The policy bit that refuses plaintext

- **It is device configuration.** The Nostr policy "is device configuration,
  not a host parameter" ([apdu.md](apdu.md#ttbegin--80-50-p1-p2-04-total-u32)),
  and "`--policy` is a simulator convenience for loading a device-owned
  policy at boot. It is not a runtime policy-change instruction"
  ([cli.md](cli.md#security-notes)). This bit is the same kind of thing: set
  at boot, in the firmware's configuration and, later, with the keystore; in
  the simulator, a start-up option. No APDU sets it and none clears it, as
  no APDU approves.
- **When it is set,** `SELECT` (public: the AID) and the handshake's own
  instructions are the only plaintext the device answers. Every other
  command must arrive wrapped; a plaintext one is refused with a status
  word and changes nothing, as `0x54` is refused with `6D00` today
  ([architecture.md, §5](architecture.md#5-apdu-surface)). A wrapped
  command with no channel open is refused the same way.
- **The downgrade question.** A host that does not wrap is refused: the
  device never falls back, and a man in the middle cannot strip a wrapper
  off, because the refusal does not depend on anything the wire says. What
  the bit does not do is make a *host* safe from a device that answers
  plaintext: a client that expects a channel must refuse a device that
  offers none, which protects the host's user. And the handshake is
  plaintext by necessity: a listener learns two ephemeral public keys and a
  session id, and nothing else.
- **The default is clear**, for development: plaintext as today, and a
  wrapped command answered after a handshake.

### 2.4 Where it sits relative to `Terminal`

- **In front of the one dispatcher.** The unwrap is written once, where
  `trusted_card::apdu` is, because both transports call that
  ([key-roles.md, §4](key-roles.md#4-does-any-path-bypass-terminal)).
  `Terminal` receives the plaintext command and does what it does today.
- **The host may not approve anything it cannot approve today.** There is
  no APPROVE APDU before or after
  ([apdu.md](apdu.md#security-properties)); `Terminal::approve` computes the
  binding over the plaintext and `Terminal::sign` recomputes it
  ([architecture.md, §3](architecture.md#3-session-lifecycle)). The
  handshake touches no backend and no stored key: its keys are ephemeral and
  its only new state is the channel, which `TT_DEAUTH` ends with the login,
  and which a new handshake replaces.
- **The first wrapped command is the key confirmation.** A host that derived
  other keys fails the tag on its `VERIFY` and is refused; the device's
  answer under `K_rsp` tells the host the same.
- **Parsing.** A wrapper over untrusted bytes walks a cursor and checks what
  remains before every slice, as every parser here does
  ([AGENTS.md](../AGENTS.md), Invariants). A tag that fails is an explicit
  refusal, never a panic.

### 2.5 What a person sees

- **On the review pages, nothing changes.** The same content, the same
  buttons, the same binding. The channel protects the wire, not the
  decision, and the display is not told that a channel exists.
- **One page, if the owner wants peers checked by eye.** At the handshake
  the device can show a short code, the first digits of a hash over the
  session id and both ephemeral public keys, and the host's client prints
  the same; a person who compares them has made the "trusted association ...
  enforced by methods external to the scheme" that SP 800-56A §7.2 names.
  It goes through `trusted-display`, whole and never clipped
  ([AGENTS.md](../AGENTS.md)). It asks for a person at connect time, which
  the PKCS#11 module's use does not have (no person approves there:
  [key-roles.md, §3.2](key-roles.md#32-what-stops-it-and-what-approves-it)).
  Proposed: shown only when a policy bit asks for it; off by default.
- **The idle screen** can say whether the channel is plain or secure, so a
  person about to approve knows. Proposed, and a change to a page a person
  sees, so a story changes with it.
- **The audit log** gains a typed record when a channel opens and when a
  plaintext command is refused under the policy. No free text: the schema
  has none ([AGENTS.md](../AGENTS.md), Invariants). New kinds, so the schema
  changes ([architecture.md, §7](architecture.md#7-audit-and-clock)).

### 2.6 The cost

- **Dependencies to add**, all Apache-2.0 OR MIT by their manifests (read
  on 2026-12-30): `aes-gcm` 0.10.3, with the features `aes` and `alloc` and
  without its default `getrandom`, which brings `aes` 0.8, `ghash` 0.5,
  `ctr`, `aead` 0.5 and `cipher` 0.4; and the `ecdh` feature of `p256`
  0.14.0, which brings `hkdf` 0.12. `aes-gcm` is `no_std` with `alloc`.
- **What the crate says of itself.** "This crate has received one security
  audit by NCC Group, with no significant findings." "All implementations
  ... are designed to execute in constant time, either by relying on
  hardware intrinsics ..., or using a portable implementation which is only
  constant time on processors which implement constant-time multiplication."
  Whether the Cortex-M4's multiplier is constant-time is not documented
  here. **Unverified.**
- **Size and time: not measured.** No code was written. For scale, the
  firmware's image is 142 KiB with the panel and 122 KiB without, of 2 MiB
  (its README); the device already makes a software P-256 signature per
  session, and one ECDH is one more multiplication of that size; AES-GCM
  over at most 255 bytes is a few blocks and their product. The numbers are
  to come from a build.
- **Code to write and review:** the handshake's two instructions; the
  wrapper, the unwrapper and the counters in `trusted-card`; the policy bit;
  the host side in `trusted-client`, which the CLI uses, and in the
  PKCS#11 module's adapter, which runs the digest flow on the card itself
  ([key-roles.md, §3.1](key-roles.md#31-the-request)); the stories. The
  standard tools need nothing: `pkcs11-tool` and OpenSSL talk to the module,
  and the module wraps. A story that sends raw APDUs with no first-party
  client keeps running with the bit clear, and a new story runs with it set
  and shows the refusal.

## 3. What this does not prove

- **That either party is who it says.** The key exchange is C(2e, 0s): a
  man in the middle reads the PIN and substitutes requests, exactly as
  without the channel (§2.1). The channel takes away the *passive* listener
  and the *corrupting* wire, nothing more, until peers are checked some
  other way.
- **Confidentiality of lengths or timing.** The header, `Lc` and `Le`, and
  the length of every field are in the clear, and so is when a command is
  sent.
- **Anything about the device-to-card wire**, which has its own channel
  that this page does not design.
- **That it works on the board.** Nothing was built, sized or timed; no
  hardware was used.
- **That the ISO 7816-4 coding is as quoted**: GlobalPlatform's table was
  read, the standard was not.
- **That the approval binding needed changing.** It did not, and it does
  not: the host approves nothing it could not approve today.

## 4. What must be decided

1. **Peers.** Whether v1 stays unauthenticated (as designed), gains the
   person-checked code page, or waits for a static-key scheme with a key
   milestone 2 provides.
2. **The instructions and status words** of the handshake, and of the
   refusals: `apdu.md` owns them, and `crates/trusted-card/tests/card.rs`
   pins them.
3. **The class byte**: `0x8C` by GlobalPlatform's Table 11-11, or another.
4. **AES-128 or AES-256**, and one derivation for both keys or two.
5. **The policy bit's home** in the firmware's configuration, and its name
   beside the Nostr policy's.
6. **The audit kinds** for a channel opened and a plaintext command refused.
7. **The stories** that change: the direct card-protocol story with the bit
   clear, a new one with it set; and the idle screen's marker, if wanted.
8. **The Renode lanes**, which send APDUs as hex lines over the console:
   they wrap, or they run with the bit clear and say so.

## Sources

Read on 2026-12-30 unless dated otherwise.

- This repository: `docs/apdu.md`; `docs/architecture.md` §3, §5, §6.1, §7;
  `docs/threat-model.md` §4 and §6; `docs/key-roles.md` §3 and §4;
  `docs/cli.md`; `docs/prior-art.md` §3; `docs/satochip-nostr.md`;
  `firmware/README.md`; `Cargo.lock` (searched for `aes`, `gcm`, `ghash`,
  `poly1305`, `chacha`, `ecdh`, `hkdf`, `hmac`); the manifests that name
  `p256`.
- NIST SP 800-56A Rev 3, *Recommendation for Pair-Wise Key Establishment
  Using Discrete Logarithm Cryptography*: §5.6.2.2.2, §5.6.2.3.4,
  §5.6.3.3, §5.7.1.2, §5.8.1, §5.8.2.2, §6.1.2.2, §6.1.2.3, §7.2:
  <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Ar3.pdf>
- NIST SP 800-56C Rev 2, *Recommendation for Key Derivation Methods in Key
  Establishment Schemes*: §4 and §5:
  <https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Cr2.pdf>
- NIST SP 800-38D (November 2007), *Recommendation for Block Cipher Modes
  of Operation: Galois/Counter Mode (GCM) and GMAC*: §5.2.1.1, §5.2.1.2,
  §8.1, §8.2.1, §8.3:
  <https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf>
- GlobalPlatform, *Card Specification v2.3.1*, Public Release: §10.5,
  §10.6 (Table 10-1), §10.7, §11.1.4.1 (Table 11-11), Annex E:
  <https://globalplatform.org/wp-content/uploads/2018/05/GPC_CardSpecification_v2.3.1_PublicRelease_CC.pdf>
- DS11189 Rev 8 (November 2023), *STM32F469xx* datasheet, Table 2:
  <https://www.st.com/resource/en/datasheet/stm32f469ni.pdf>
- The crates, from the local cargo checkout and from crates.io:
  `p256` 0.14.0 (`Cargo.toml`, `src/ecdh.rs`); `elliptic-curve` 0.14.3
  (`src/ecdh.rs`, `src/public_key.rs`); `aes-gcm` 0.10.3 (`Cargo.toml`,
  `README.md`); `hkdf` 0.12.4 (`Cargo.toml`).
