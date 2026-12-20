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

## 2. Firmware

The other session also replaced the blink binary with a signer firmware on
embassy: the display, the touch controller, the terminal and a demo loop.
Its base was the same `8308178`. This half was rebuilt rather than taken;
the table says why, item by item.

| change in the other session | verdict here | reason |
|---|---|---|
| embassy and the `embassy-stm32f469i-disco` board support package | adopted | specte-rs runs on this board with that package at that revision (`1c0dd34`); it is the owner's own, and it documents the board's quirks (the phantom touches of the FT6X06) from hardware runs |
| the display drawn through a frame buffer of its own over a forgotten controller | not taken | the package has a view over its frame buffer that draws; keeping the controller alive is how specte-rs does it |
| a text renderer that wraps values but drops every field after the page is full | replaced | a review with more fields than fit was not shown in full. `trusted-display` lays the review out and pages it; a test joins the value lines back to the values |
| touch: the first sample acts, no filter | replaced | the package documents phantom touches at the edges of this very panel, and its filter was not used. `trusted-display` recognises a tap (held for several samples, released on the same button) and only inside buttons well away from the edges |
| the PIN verified at boot with a fixed value | not taken | that is no PIN. The PIN is fixed when the image is built (`SIGNER_PIN`), there is no default, and an image without one offers no card |
| a clock that always reads zero, an audit sink that drops every record, a hand-written xorshift generator for serials | replaced | time since boot with a provenance that says it is no wall clock; the card's audit records go out on the console; serials come from the chip's random generator |
| a demo loop that makes requests on the device | replaced | the console carries the card protocol, so a host can drive the same flows the simulator does |
| `build.rs` adding `-Tdevice.x` by hand | not taken | not needed; specte-rs's firmware has no build script and runs |
| `memory.x` with 320 KiB of RAM | kept, for another reason | the package ships its own `memory.x`, its build script runs first, and the linker finds that one first: ours only matters when the two agree |
| a second binary, `signer-blink` | adopted | it keeps a lane that needs none of the display hardware |

### The Nostr key is host-only

The firmware cannot have the simulator's Nostr key: the software backend's
own manifest says so (`software-backend = ["std", …]`, "for the simulator
and tests"), and it pulls in an operating-system random source that the
firmware target does not have. `trusted_card::standard_terminal` takes the
Nostr key as optional, and registers the Nostr application only when the
device has one. On the firmware a Nostr request is `6A86`, unsupported.

### Two things the board package taught

- **Whose `memory.x` runs.** A package with a build script can bring its
  own. The first symptom was a stack pointer 64 KiB above where ours said
  the RAM ends.
- **`clipped` and `cropped` are not the same.** The first picture rendered
  through `clipped` with coordinates for `cropped`: the title lost its
  first letter and the band's text vanished into the header. Looking at the
  picture caught it; a test that only counts ink in the right rows did not.

### The test seam for touch

Renode models no touch controller, and the firmware approves only on a
tap. The seam is a cargo feature, `test-touch`, under which the console
takes `T <x> <y>` (a finger down there) and `T` (lifted). It feeds the same
tap recognition the controller feeds. The first version of it injected one
sample per line, and under Renode no tap was ever recognised: the device
ticks every 20 ms and, with no controller, reports "no finger" on each
tick, so three lines 300 ms apart were three one-sample touches. A real
controller reports the finger on every poll while it is down; the seam now
means that. The gate refuses the feature in a board image, and the Renode
lane fails without it (33 of 47 checks pass, the 14 that need the tap fail),
so it is not vacuous.

### What Renode showed

- **It runs the stack.** With a platform file of two lines (the generic
  STM32F4 plus the upper 64 KiB of SRAM) the embassy images boot, the
  console works, and the timer interrupts. The firmware answered its
  console: 47 checks pass, including a digest signature, a certificate and a
  manifest signature that verify on the host under the key the device
  published.
- **A program counter proves nothing.** The old smoke test looked for a PC
  in the flash; a wait loop that never ends has one. The blink image now
  speaks on the console and keeps speaking, and the smoke test requires it.
- **Its timers are where the platform says.** The generic F4 file gives the
  timers 10 MHz; the firmware's default clock makes it expect 16 MHz; what
  the firmware counts as two seconds took 3.2 s of emulated time.
- **A line that arrives while the device is transmitting is not received
  whole.** A 76-byte line sent the instant the previous reply began lost its
  first 37 bytes, four times out of four. The same line sent byte by byte
  arrived whole, a burst that arrived while the device was busy without
  transmitting arrived whole, and the terminal's telnet mode made no
  difference. The HAL's interrupt handler takes one received byte per
  interrupt. Whether a board behaves the same is not known; it is the first
  thing to try there. Until then the console is one line at a time, which
  any host on a request-and-answer protocol does anyway.

### What this session did not do

- Flash anything. `stm32-ccid` was free at the last read-only query, but
  no owner-authorized hardware window was given, and the display seat is
  held by another bench.
- Decide what carries USB. `ccid-firmware-rs` has the CCID stack and the
  Renode USB/IP lane, on `stm32f4xx-hal`; this firmware is on embassy. The
  two cannot share the chip. That is recorded as an open decision in
  [roadmap.md](../roadmap.md).
- Run `cargo clippy --all-targets` for the firmware target: its host tests
  need `std`. The gate runs clippy for the target's binaries and the tests
  on the host.
