# Satochip Nostr integration plan

Status: **adapter seam implemented; real card client not wired**.
`trusted-satochip` has the APDU layer and a `SatochipNostrBackend` over a
`SatochipNostrCard` trait. The missing piece is the secure-channel/PIN/BIP32
client that implements that trait. The best place for it is `specte-rs`'s
`rust/satochip`, which already has the channel, PIN, BIP32, and authentikey
pinning.

## Why Satochip fits Nostr

- Nostr uses BIP340 Schnorr over secp256k1. Satochip v0.14-0.2 and later
  support Schnorr **for Nostr without key tweaking** (release notes:
  "Schnorr signature support for Nostr (no key tweaking)").
- The seed stays on the card; the device asks for the x-only public key and
  for signatures over 32-byte event IDs. This is the same shape as
  `specte-rs`'s `SatochipKey`, but with Schnorr instead of ECDSA.
- The card has feature policies. Both `feature_schnorr_policy` and
  `feature_nostr_policy` must be enabled; a card with 2FA is out of scope
  here.

## APDU contract

CLA is `0xB0`. These commands run inside the secure channel.

### Stage the untweaked key (Nostr bypass)

```
INS 0x7C  TaprootTweakPrivateKey
P1        key number, or 0xFF for the last BIP32-derived key
P2        0x01  TAPROOT_BYPASS_TWEAK
data      empty
```

Response:

```
pubkey_size u16 = 65
uncompressed pubkey 65 (0x04 || x || y)
sig_size u16
authentikey signature over the preceding bytes
```

The x-only Nostr pubkey is `x` (bytes 1..33 of the uncompressed point).
Verify the authentikey signature against the pinned card authentikey before
trusting it.

### Sign the event ID

```
INS 0x7B  SignSchnorrHash
P1        0x00
P2        0x00
data      32-byte event ID
```

Response: 64-byte BIP340 signature (`R || s`). The card draws `aux_rand`
on-card; signatures are not byte-reproducible, so verify rather than compare.

## `specte-rs` client changes

Add to `rust/satochip/src/protocol.rs` (use the applet's name,
`INS_TAPROOT_TWEAK_PRIVKEY`):

```rust
pub const INS_TAPROOT_TWEAK_PRIVKEY: u8 = 0x7C;
pub const INS_SIGN_SCHNORR_HASH: u8 = 0x7B;
pub const TAPROOT_BYPASS_TWEAK: u8 = 0x01;
```

Add to `Satochip`:

```rust
pub fn taproot_bypass(&mut self, keynbr: u8) -> Result<PublicKey, Error> {
    let data = self.send(
        &protocol::command(ins::TAPROOT_TWEAK_PRIVATE_KEY, keynbr,
                           protocol::TAPROOT_BYPASS_TWEAK, &[]),
        Again::Never,
    )?;
    // parse [pubkey_size u16][pubkey 65][sig_size u16][sig]
    // verify the authentikey signature
    // return the x-only key or PublicKey
}

pub fn sign_schnorr_hash(&mut self, keynbr: u8, hash: &[u8; 32])
    -> Result<[u8; 64], Error>
{
    let data = self.send(
        &protocol::command(ins::SIGN_SCHNORR_HASH, keynbr, 0, hash),
        Again::Never,
    )?;
    // data must be exactly 64 bytes
}
```

The existing `send` already handles channel loss (`9C20`-`9C23`), PIN
re-verification (`9C06`), authentikey checks, and session invalidation. Do
not bypass it with raw APDUs.

Then implement `SatochipNostrCard` in this repository (or in a small
`trusted-satochip-specte` adapter crate):

```rust
impl SatochipNostrCard for Adapter {
    fn public_xonly(&mut self, path: &[u32]) -> Result<[u8; 32], BackendError> {
        let key = self.client.extended_key(path, true).map_err(...)?;
        self.client.taproot_bypass(0xFF).map_err(...)?;
        Ok(key.public.x_only_public_key().0.to_byte_array())
    }

    fn sign_schnorr(&mut self, path: &[u32], hash: &[u8; 32])
        -> Result<[u8; 64], BackendError>
    {
        // re-derive/stage if the card lost the session; the client's
        // recovery logic does this once per command
        self.client.extended_key(path, true).map_err(...)?;
        self.client.taproot_bypass(0xFF).map_err(...)?;
        self.client.sign_schnorr_hash(0x00, hash).map_err(...)
    }
}
```

Use a dedicated BIP32 path for Nostr (for example a NIP-06-style account
path) so the Nostr key is not the CA key. Pin the card authentikey at first
use and refuse a swapped card before sending the PIN.

### Version hazards

- **Before v0.16-0.1, `SignSchnorrHash` destroys the staged key.** A second
  signature then uses the previous nonce as the private key, putting the key
  one discrete log away from exposure. Either re-stage before every signature
  (the sketch above does) or refuse Schnorr below v0.16-0.1. Do not treat
  v0.14-0.2 as a repeated-signature target without this rule.
- **v0.16 transient keys are cleared on deselect/reset.** Derive, stage, and
  sign in one card session.
- Status words to map: `0x9C06` PIN not validated, `0x9C4A` feature disabled,
  `0x9C13` nothing staged, `0x9C43` tweak error, `0x9C4C` invalid nonce.
- The applet names the instruction `INS_TAPROOT_TWEAK_PRIVKEY`; keep that
  name in the Rust constant to avoid drift.

### Local client sources

- `specte-rs` Satochip client is on local branch `pr-gate-474` at
  `/home/ubuntu/specte-virt/specte-rs` (`rust/satochip`), not on `main`.
  It has the secure channel, PIN, BIP32, authentikey pinning, and recovery,
  but no Schnorr constants/methods.
- A second MIT client exists at
  `/storage/src/specter-javacard/tests/host/satochip-client`, with a
  machine-readable protocol spec and golden vectors. It does not verify the
  authentikey signature in `channel.rs::init_response`, so do not use it as
  the sole trust base without adding that check.
- Applet source for semantics (AGPL-3.0, read-only):
  `/storage/src/satochip-applet-farm` and
  `/storage/src/cardbench-satochip/SatochipApplet`.

## Test plan

1. **Mock card** (done in `trusted-satochip`): APDU shapes, response parsing,
   backend routing, signature verification.
2. **Virtual Satochip**: `vcard-satochip` place (jCardSim behind the
   vjavacard bridge in `ccid-firmware-rs/tests/hardware/host/vjavacard`),
   applet v0.14-0.2 and v0.16-0.1. Run the Nostr flow through `trusted-sim`
   with a `SatochipNostrBackend` replacing the software key. Verify the event
   ID and BIP340 signature on the host. On v0.14-0.2, re-stage before every
   signature; prefer v0.16-0.1+ for repeated signing.
3. **Real card**: lease the reader place, personalize a test card, repeat the
   same flow. Record the applet version and card authentikey fingerprint.
4. **Negative paths**: feature disabled, 2FA enabled, wrong PIN, swapped
   card, lost channel, seed reset. The device must fail closed and never
   produce a signature.

## Sources

- SatochipApplet releases: <https://github.com/Toporin/SatochipApplet/releases>
- pysatochip `card_sign_schnorr_hash` and `card_taproot_tweak_privkey`:
  <https://github.com/Toporin/pysatochip>
- Satochip applet source `SignSchnorrHash` / `TaprootTweakPrivateKey`:
  <https://github.com/Toporin/SatochipApplet>
- `specte-rs` Satochip client:
  <https://github.com/Amperstrand/specte-rs> (`rust/satochip`, local branch
  `pr-gate-474`)
- `specter-javacard` Satochip client:
  `/storage/src/specter-javacard/tests/host/satochip-client` (MIT, with
  protocol spec and golden vectors)

## Labgrid

`vcard-satochip` is the virtual Satochip place; it was free at the last
query, but a CI lease may hold it. `stm32-ccid` and `f469-specter-film` are
the F469 seats. See
[labgrid.md](labgrid.md). Do not personalize or reset a card without an
owner-authorized window.
