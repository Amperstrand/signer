# Verification

Last host run: 2026-12-30, Rust 1.100.1, Linux x86_64, OpenSSL 3.0.13, OpenSC
`pkcs11-tool`, OpenSSL `pkcs11-provider` 0.3, Python 3.12 with
`cryptography`, `secp256k1`, and `bech32`.

## The rule

A host pass proves the application logic and the APDU contract. It does not
prove that the STM32F469 runs, that a key is hardware-protected, that the
LCD is trusted, or that a physical reader accepts the profile. Those claims
require the Renode and board lanes described in
[emulation.md](emulation.md).

## Commands

```bash
./scripts/test.sh
```

On a warm build it takes under a minute. (It had taken a quarter of an
hour: every exchange with the simulator waited about 40 ms on Nagle's
algorithm, two hundred times longer than the answer took to make.)

This runs, in order:

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets -- -D warnings`
3. `cargo clippy -p trusted-satochip --features mock --all-targets -- -D warnings`
4. `cargo build --locked -p trusted-sim -p signer-cli -p trusted-pkcs11`
5. `cargo test --workspace --locked`, which includes the user stories
6. `cargo test --locked -p trusted-satochip --features mock`
7. `cargo check --locked -p trusted-core -p trusted-backend -p trusted-ca -p trusted-firmware -p trusted-nostr -p trusted-ui -p trusted-card -p trusted-display --target thumbv7em-none-eabihf`
8. `cargo build --locked -p signer-firmware --target thumbv7em-none-eabihf --bins`,
   and the same with `--no-default-features`: the firmware with the panel,
   and with the console only. Both are built with a PIN made for the run.
   The PIN is fixed when the image is built, and without one the card is
   compiled out, so linking would prove half as much
9. `cargo clippy --locked -p signer-firmware --target thumbv7em-none-eabihf --bins -- -D warnings`,
   and the same without default features
10. `cargo test --locked -p signer-firmware --features test-touch`: the
    firmware's console on the host, with the touch seam it is tested with
11. `scripts/test-count.py`: the "Total" line of this page is the number of
    Rust tests the builds above run
12. A check that neither test feature (`test-touch`,
    `trusted-card/test-auto-approve`) reaches the board image. Then
    `scripts/test-gate-checks.sh`: the gate's own checks, proved to fail on
    what they refuse — an image with curve symbols where there should be
    none and one without where there should be some, a features listing
    with a test feature, a page that lies about the count of tests, and a
    walkthrough page edited by hand (that last only where every tool the
    stories run is installed; elsewhere the script says it was not tested)
13. A check on the image built without a PIN: it carries no curve code,
    no function or data symbol in a loaded section named for a curve crate
    (`readelf`, or `llvm-readelf`; skipped with a notice when neither is
    installed). The image built with a PIN is checked to carry it, so the
    absence means something
14. `cargo build --locked -p trusted-sim`
15. `python3 scripts/trusted/demo_cert_issue.py`, which fails the gate only
    where a check verified false, and says on stderr which check could not
    run (below)
16. `scripts/story-docs.sh --check`: the walkthrough pages in `docs/stories/`
    are rendered again and must match what is committed

CI runs this same script. It keeps the registry and `target/` between
runs (`Swatinem/rust-cache`), so its gate step takes under two minutes
once warm; a cold build is nine.

Step 16 compares only where every tool the stories run is installed:
`pkcs11-tool`, OpenSSL's `pkcs11-provider` and Python `cryptography`, whose
scenarios a run leaves out without them, and `nak`, whose step the Nostr
page records as skipped. Where one is missing the pages are neither
compared nor rewritten, and the gate says which is missing
(`scripts/gate-checks.sh` names them, once, for both scripts). CI installs
them all.

On any host with Renode 1.16.1 on the `PATH`; CI runs them too, in its
`renode` job, under the self-contained build of that version fetched from
Renode's release and checked against the digest GitHub publishes for it:

- `./scripts/renode-smoke.sh` boots the blink image and requires that it
  says it is up on the console, that it says so again later, and that the
  program counter is in the flash.
- `./scripts/renode-firmware.sh` builds the signer image without the panel
  and plays a session over its console: 52 checks, below, after checking
  the image built without a PIN (5 checks).
- `tests/hardware/renode/selftest_serial.py <image>` runs the same session
  through the serial-port code, over a pseudo-terminal bridged to Renode,
  with the taps asked for as a person would be asked: the board's way,
  as far as it goes without a board.
- `scripts/trusted/soak_sim.py [signatures]` runs the simulator on the host
  (no Renode) and watches its resident size while it signs 20,000 digests
  through the TCP card surface, with the demonstration's client. Measured:
  18.8 s, and 3908 kB a tenth of the way in and at the end. It is the
  simulator's own parts that are looked at this way (the card surface, the
  audit file); the card's heap is counted by the host soaks above.
- `tests/hardware/renode/soak.py <image> <rounds>` signs again and again on
  one emulated device (the lane runs ten rounds): each round a digest, every
  third round also a certificate and a manifest, each verified on the host
  under the published key, and each round ending in a logout, a refusal
  before the PIN and a login. A run of 150 rounds took 878 s, signed 150
  digests, 50 certificates and 50 manifests, and left the device idle,
  logged in, and saying the same of itself as at boot. It shows that
  nothing fails with time; it cannot show that nothing grows, as the
  device reports no heap size. The host soak does that
  (`trusted-card` soak, above).

## What the user stories prove

The stories in [`crates/signer-stories/features/`](../crates/signer-stories/features)
run the real tools against a simulator of their own and are rendered into the
[walkthroughs](stories/README.md). A story is listed here only for what its
`Then` steps assert.

| Story | Scenarios | What it proves, and with what |
|---|---:|---|
| [Inspect the signer](stories/inspect-the-signer.md) | 1 | the device lists two keys (P-256 for the CA, secp256k1 for Nostr) and an idle state |
| [Review before signing](stories/review-before-signing.md) | 3 | at the wire: the device shows a certificate, a Nostr event and a digest in full before anything is signed, and a refusal leaves no signature |
| [Sign a Nostr event](stories/sign-a-nostr-event.md) | 4 | the event ID is SHA-256 of the serialized event and the BIP340 signature verifies, both with libsecp256k1; `npub` and `note` decode to the pubkey and the ID; `nak` checks it when installed; an event naming another key, a disallowed kind and a stale timestamp are all refused with nothing signed |
| [Issue a certificate](stories/issue-a-certificate.md) | 3 | OpenSSL verifies the issued certificate against the CA root and reads back its subject, issuer, CA:FALSE, key usage and SAN; a name outside the policy and a request altered after signing are refused |
| [Sign a digest](stories/sign-a-digest.md) | 2 | the review says DIGEST ONLY; the raw signature verifies with the OpenSSL CLI after conversion to DER; a digest of the wrong length is refused |
| [Use standard HSM tooling](stories/use-standard-hsm-tooling.md) | 9 | through PKCS#11: `pkcs11-tool` lists, exports the certificate and signs; the signature verifies with OpenSSL; a wrong PIN is refused; OpenSC's fork test passes; OpenSSL's provider loads the key, which it cannot print; it signs, and `openssl ca` issues a certificate that chains to the root |
| [Verify the audit log](stories/verify-the-audit-log.md) | 10 | the first record of a device's log says how its key was made, read as JSON field by field: the generator, no reset, the continuous test passed, nothing of the key; a simulator started on a generator that fails a check makes no key and writes no record, for both ways to fail, and says why; a log the device wrote verifies to a head tag, and again to the same one; a record changed, removed or reordered, a first record gone and a line that is not a record are each found, by line; the limit, shown with the rest: a log cut short at its end, or with its last record changed, verifies, to another head; the head tag as a contract: `--evidence-dir` keeps it beside the log, and `--expect-head` accepts the whole log and refuses it cut short, cut to nothing and with its last record changed, naming both tags, and refuses a tag that is not one; `audit export` writes the log byte for byte with its head tag, which `--expect-head` then accepts, refuses a log that does not verify without writing anything, and does not replace an earlier one; and what the contract does not close: a cut log whose tag beside it was rewritten verifies against that tag, and only the tag kept from the whole log refuses it |
| [Talk to the card directly](stories/talk-to-the-card-directly.md) | 7 | the security rules at the wire: commit before approval is `6982`, reject then commit is `6985`, approval then commit returns a 64-byte result that verifies with the key read off the card, INS `0x54` is `6D00`, three wrong PINs lock the card, public keys can be read without a login and a logout closes the card; and the Python demonstration, written from the documentation alone, passes |
| [A login does not outlive its host](stories/lock-an-idle-login.md) | 3 | a login left idle for 121 s ends on the device's own clock before the host asks for anything (the simulator's console moves the clock, and gives the card a tick as it does): the console says the PIN is not verified and the display shows `failed`, the next request is `6982`, the log holds one `expire` / `idle` record and no signature, and the PIN given again opens a new login; 110 s in, the login holds; a review left waiting for 121 s is ended by the session's bound, not the idle bound's: the commit is `6982`, the log holds one `expire` / `timeout` record, no idle one and no signature |

In all of them, every signing operation is matched by exactly one approval in
the device's audit log, and every refusal by no signature at all. A step
without a matching definition fails the run, so a story cannot quietly stop
checking something.

What the stories do not prove: that the tools' behaviour would be the same
against other versions of themselves (the pages pin one set), that the
simulator matches hardware, or anything about performance.

## What the Rust tests prove

| suite | count | proof |
|---|---:|---|
| `trusted-core` unit | 37 | approval-binding sensitivity, session wipe, clock provenance, stable error codes, DER signature conversion; the checked read of a generator, with a scripted one: a healthy generator is read and its report says so; a repeated word is refused and stays refused, with nothing of the read left in the buffer; a fault is one reset, and the word after the reset is neither used nor compared while the next one is compared with the last used; a fault in that word counts too; a generator at fault on every word is refused after exactly `MAX_RESETS` resets and is not asked again; resets add up over the life of the device; a read that is not whole words; a source behind a box. These are the tests the reference manual of the STM32F4 leaves to software, on a host: nothing of the chip is in them; every audit record is one line of JSON, with `null` where a field does not apply, text that would break a line is escaped, and the tag of the record before it as the last field; a `keygen` record carries the generator's three fields, fifteen keys and nothing of the key, and starts a chain; the chain: a chain verifies to its head tag, a record changed, removed or reordered is found at the line after it, the first record must say zero before it, a line that is not a record as the device writes it is found, in seventeen ways (the tag missing, twice, not last, not hexadecimal; another field missing or out of order; a sequence that is not a number; an operation the device does not write; a value of another kind; something after the record; a line that only ends as one, which is not a one-record log); and every record of every kind, with every optional field set, is read as one; a value cannot counterfeit the field, a log written again by another tool is not the device's, and a log that continues another joins it by the head tag; and the limit, as a test: the last record changed, or a log cut short, verifies to another head; an audit record is read only within its bytes: every truncation is not a record; every byte removed, and every byte replaced by any ASCII byte, gives not a record or a record whose tag is the one written where the device writes it; a number of ten thousand digits and a string of four thousand escapes are read by what remains, and a tag of sixty-three or sixty-five digits is not a record |
| `trusted-core` integration | 14 | PIN before session, no sign before approval, reject/cancel terminal, cleanup deauth, timeout, backend failure leaves no result, public-key failure fails closed, self-verify error fails closed; the idle bound on a clock the test moves: a login that has heard nothing from the host for longer than the bound ends, to the last moment of the bound it holds, the PIN is gone, one `expire` record says `idle` and nothing more is written; anything the host sends starts the bound again; a review left waiting past the idle bound is the session timeout's, which ends it without a signature and takes the PIN with it; a logout ends the bound with the login, and a login never made has none; every record a terminal writes carries the tag of the one before it, through a wrong PIN, a signature, a rejection and a logout, and the lines the sink was given verify to the terminal's own head; a device's first record says how its key was made, every record after it says nothing of a generator, the log verifies to the terminal's head and is no chain without that first record |
| `trusted-backend` | 14 | sign/verify roundtrip, PIN enforcement and lockout, unknown key rejection, software vs generated origin, virtual-card session semantics, mock failure injection; a key made from a generator through the checked read, with a scripted one: a healthy generator makes a key whose public half is the one made from exactly those bytes; a generator that repeats a word, or one past its resets, makes none; one that faulted once on the way makes a key whose report says the reset |
| `trusted-ca` | 24 | good CSR, unsupported extension, wrong SAN, missing KU, malformed DER, tampered PoP, DER signature roundtrip, KU parser, strict subject/DNS, byte-identical TBS, long-form TLV writer; the DER reader refuses, by name, every truncation, every length form at its largest, the indefinite and non-minimal forms, and a structure nested 100,000 deep, and takes from a level at most the elements a CSR can hold there: a level of 32,767 empty elements is refused without a list of them being built, with fewer than 16 KiB asked for where the old walker asked for 1,572,768 bytes (`tests/walker_bounds.rs`, with an allocator that counts); a serial number the generator refused refuses the certificate |
| `trusted-firmware` | 6 | good manifest review/sign, target/size/counter policy, malformed magic/version/trailing/non-printable rejection; a manifest is read only within its bytes: every truncation, at each of seventy lengths, names the field that was cut; a length byte of zero, one past the most and 255 is refused, and a byte that is not text; the image length and the counter are held to the policy at zero, at the largest u64, and at the policy's bounds |
| `trusted-nostr` | 17 | NIP-01 parse/ID vector, malformed input, control/bidi rejection, policy matrix, policy JSON roundtrip and example config, device-pubkey binding, Schnorr sign/verify, PIN lockout; every truncation of an event is refused, each field is read only within its bound (the pubkey thirty-two lowercase hexadecimal bytes, the integers a u64 and a u16, 64 tags of 16 strings and 256 bytes, content of 4096 bytes), and arrays or objects nested 100,000 deep are refused by the JSON reader's own depth limit, never the stack; a policy document is refused at every truncation |
| `trusted-satochip` | 4 | Nostr APDU shapes, bypass response parsing, backend routing to a mock card; a bypass response is refused at every truncation and for any size but 65, and a signature of any length but 64 |
| `trusted-ui` unit | 1 | the display turns to the next page of a review and no further, and stays put without a layout |
| `trusted-display` unit | 11 | a review is shown in full: every field's value lines join back to its value, a page never ends on a field's name, and a 600-character value ends on screen; characters outside printable ASCII are a `?`; a wrap drops nothing and breaks prose after a space; titles, bands and every failure code take one line; only the buttons take a touch, not the edges of the panel nor the gap between them; a tap is a finger that stays on one button for several samples, made on the page it went down on: a finger at rest across a change of page taps nothing, and nor does one that goes down on one review and comes up on another; a default pointer is a new one; ink lands where the layout says and nowhere in the margins |
| `trusted-card` integration | 22 | the card with no simulator: CA, digest, firmware-manifest and Nostr flows; PIN try counter and lockout; no APPROVE APDU; malformed Lc and wrong CLA; a result ends with its session; a session left open past its bound ends before the card answers, as on the firmware's tick, with one `expire` record and the PIN gone; the idle bound on a clock the test moves: to its last moment a login holds, and one tick past it the login is over, on a tick of the device or before the card answers, the next request is `6982`, the display says `idle-timeout`, one `expire` record says `idle` with nothing of a session in it, the applet stays selected and the PIN alone opens a new login; a status request, a public key and even bytes that are no APDU each start the bound again, and a tick of the device alone does not; a review waiting is its session's to end, not the idle bound's: within the session's bound it is approved and signed, past it nothing of it can be approved or fetched; reject and cancel are terminal; public keys are read without the PIN and sign nothing; `TT_DEAUTH` ends the result, the session and the PIN state; a certificate whose serial number the generator refused is `6985`, leaves the display on `generator-refused`, writes `reject:generator` and signs nothing, while a digest on the same card still signs; every audit line is JSON, and the log is one chain through a signature, a request superseded, a refusal and a logout, to the head the terminal holds; automatic approval does nothing until it is switched on; the display opens a review on its first page and does not follow the host's page reads; with every Lc from 0 to 255 and every length of APDU round the data (33,920 shapes) an APDU is taken exactly when its bytes are the data Lc names; every offset and length of a result, every page number, and a declared size at and past the bound are answered within them |
| `trusted-card` soak | 1 | a thousand rounds on one card, in a process whose allocator counts the bytes live: each round a digest signature verified with the backend, every third round also a certificate and a manifest, and each round ending in a logout, a refusal before the PIN and a login; one approval for every signature; the audit of every round continuing the chain of the round before, so that a thousand rounds are one chain; and the same number of bytes live after every round. Writing it found the card keeping the storage of its last result after a logout (`Vec::clear` keeps the allocation), with its size following that result; fixed, and the test fails on the old line |
| `trusted-sim` integration | 9 | the console drives the local actions and writes a PNG; the console lets time pass (`advance-time`, whole milliseconds, forward only), and gives the card a tick as it does: to the last moment of the idle bound a login holds and a status says `pin: true`, one millisecond past it the login is over with no request made, the next request is `6982` until the PIN is given again, and the log holds one `expire` / `idle` record and no signature, stamped `host-sim-wall`; the audit file holds one JSON line per record of a signing session, and the file a simulator writes verifies as one chain to the head the device holds, with an approval changed afterwards found at the next line; the first record of the file is the key's, from the operating system's generator with no reset, and the file is no chain without it; a generator that repeats a word, or one at fault on every word, makes no simulator, no fixtures and no audit file, and says why; a run refuses an audit path that already holds records, and leaves the log untouched; the documented defaults; every line the console cannot read, cut at each byte or nested 100,000 deep, is answered with an error and the console reads on |
| `trusted-sim` card surface | 3 | an idle connection does not block another; both reach the same card; and an APDU is answered at once: fifty round trips in well under half a second. The simulator used to write each answer as two small writes and wait, on Nagle's algorithm, about 40 ms for the host's acknowledgement of the first, which every exchange in every test and story paid; with the old answer put back it takes two seconds; a frame that cannot be read whole, a length that names more than is sent, a half length and one of no bytes, ends its connection with nothing answered, and the card is where it was for the next connection |
| `trusted-client` unit | 7 | the session codes match the device's definitions; review pages parse, and a page must repeat the header of the review it belongs to; a frame, a result, a public key and a review page are read only within what arrived, against a card of the test's own; a result's length from the card is not set aside before it is read: a card that claims 4,294,967,295 bytes makes the client ask for under 1 MiB, where the old line asked for all of it |
| `trusted-pkcs11` unit | 8 | complete, non-NULL function list reporting 2.40 with the signer entries wired in; PIN padding and length rules; login and refusal return values; fail-closed classification; a hash is reduced to the order of the curve |
| `trusted-pkcs11` fork | 1 | with the module started by the process, as a host that loads it has it: a child that only finalizes, and one that signs with the session it inherited, leave the parent's simulator, its files and its login alone; a child that initializes gets a module of its own. Each child that fails turns the test's failure (a panic in a forked child would otherwise be swallowed by its copy of the test harness), and with either check removed the test fails |
| `trusted-pkcs11` cycles | 1 | thirty cycles of loading, using and unloading the module in one process, as a CA that re-reads its configuration does: each starts exactly one simulator (the kernel's count of the process's children), signs three digests that verify under the device's key, and ends it; none is left behind. With the module forgetting its adapter instead of dropping it, it fails on the first cycle |
| `trusted-pkcs11` integration (`cryptoki`) | 1 | through the standard Rust client: token flags and ECDSA-only mechanisms; a listing in a stable order; no signature before login; wrong PIN refused and NUL-padded PIN accepted; login is token-wide; exactly one device signature per client signature; certificate key verifies the raw signature, also for a 20-byte and a 64-byte hash; the public key is the device's and a certificate of another key is refused; logout and last-session logout, which end the login on the device too |
| `signer-cli` unit | 10 | the head tag as a contract: a log cut short at its end, cut to nothing, or with its last record changed verifies on its own, and each is refused by `--expect-head` with both tags named, while the whole log is accepted, and the same tag in upper case with it; a tag that is not 64 hexadecimal digits is refused before the log is checked; a broken chain is named as before, whatever head is expected; an export holds the log byte for byte (a last line without a break stays so, to the same head) with its head tag beside it, refuses a log that does not verify and writes nothing, and does not replace an earlier one, while an evidence directory a run keeps writes over its own; and an evidence directory keeps the head tag beside the log: zero for a run that never reached the device, and none for a log that does not verify, which is kept as it is; hexadecimal on the command line is read as bytes: text whose bytes are not pairs of digits is refused whole, where the old line panicked on a cut inside a character (`--hash aéa`) |
| `signer-firmware` unit | 27 | the firmware's device and its console around a card, with no hardware. The device's key is made from a scripted generator through the same code the board uses, short of the generator itself: the first record says how the key was made, and a signature's records are one chain from it to the terminal's head; a reset on the way is in the record; a generator that repeats a word, or one past its resets, makes no card and writes nothing; one that refuses after the key refuses the next certificate with `6985`, `reject:generator` and the display's `generator-refused`, while the chain stays whole; serial numbers are the generator's words in pairs; and the console says the key's record once, after the first line the host sends. Then the console: in each build the audit records it says form one chain, from a first that says zero before it, and one changed on the way is found at the line after it. Twenty-two tests run in each of two builds, with and without `test-touch`; four belong to the build with it and one to the build without: bytes become lines (split reads, two lines in one read, not text, a line too long refused whole); the device answers each APDU with its status word and data, then its audit record and a screen that changed; the card has no Nostr key, so a Nostr request is unsupported; the session timeout ends a session that was left open, leaves nothing to approve or fetch, and takes the PIN with it; a login that hears nothing from the host for longer than the idle bound ends on the device's tick, to the last moment of the bound it holds, a status line on the console is not the host, the record says `expire` / `idle`, the display says `idle-timeout`, and the next request is `6982` until the PIN is given again; the audit queue is bounded; with `test-touch`, a finger put down through the console is a finger (one tick is not a tap, a slide off the button is not, the edges are not, three ticks on approve are), a finger resting where approve will be before the review appears approves nothing when it is lifted, and a request the host replaces under a finger is not approved by its release; the device says its boot line again when asked, and asking changes nothing; and without the feature the console takes no touch; an answer of the card is read backwards from its status word by what remains, and one without it is said so; every byte value, as a whole byte of hexadecimal, alone on a line and inside an APDU, is answered or dropped; every truncation of a console line is answered; a finger line is read whole or refused |
| `signer-firmware` soak | 1 | five hundred sessions through the console, with `test-touch`, in a process whose allocator counts: each round a digest, every other round also a certificate (its page turned with a tap and approved from the second) and a manifest, twenty idle ticks with the display laid out on each, and the redraw after every line as the firmware's loop does; after every round from the third the same number of bytes is live. With an allocation leaked in the redraw it fails on the first round |
| `signer-stories` unit | 9 | every row of a step's table is checked, the first included (it used to be skipped as a header, so 15 checks in six walkthroughs were not being made, and each walkthrough showed one check fewer than its table had rows); the walkthrough renderer: placeholders replace per-run values; OpenSSL's names read the same whichever version printed them, and so does `pkcs11-tool`'s listing; audit records are counted, and a line that is not one JSON record is an error; the background is shown once and blank lines collapse; link anchors |
| `signer-stories` features | 2 | every feature file parses and has scenarios with steps; every tag that names a tool is one the runner knows, and every scenario whose steps run a tool that may not be installed carries that tag, read with the parser the runner reads them with |
| `signer-stories` documentation | 1 | every relative link in the front page and under `docs/` leads to a file or directory that exists and, when it names a heading, to that heading |

Total: 231 Rust tests, plus the 42 story scenarios (425 steps). The total is
what `scripts/test-count.py` reads from the build (a test that runs in more
than one build is counted once), and the gate fails if this line says
otherwise; the rows above are kept by hand, in the grouping of their suites.

### Parsers of untrusted bytes

Every parser that reads a length the host or the card supplied was read
through, and fed what breaks a reader: every truncation, a length larger
than its buffer, zero, the largest a field can name, nesting as deep as the
input allows, and every byte value ([development.md](development.md#parsing-untrusted-bytes)).
What was found, by file (2026-12-30; the host's `usize` is 64 bits, so the
tests pin the refusals on the host, and the firmware's target, where the
sums wrapped, runs none):

| parser | found |
|---|---|
| `trusted-ca`: the DER reader and the walker | **not safe, fixed.** The reader compared `pos + len` with the input's length: four bytes of length beside a cursor do not fit in the firmware's 32-bit `usize`, the sum wraps in a release build, and the slice of the content panicked (`30 84 FF FF FF FF`). The walker collected a level into a list before the caller counted it: 32,767 empty elements asked for 1,572,768 bytes on a 192 KiB heap, where an allocation that fails is an abort. The reader now walks a cursor and checks what remains; the walker takes at most the elements a level can hold |
| `signer-firmware` console (`protocol.rs`) | **not safe, fixed.** A card answer's status word was placed by `len - 2`, which runs past the start of an answer shorter than two bytes. It is now found by what remains. The lines of the console were safe: every byte value and every truncation is answered |
| `trusted-client`: the result reader | **not safe, fixed.** The length a card reports for its result was set aside whole before a byte of it arrived. At most 4 KiB is set aside now. The frame, public-key and review-page readers were safe |
| `signer-cli`: `--hash`, and the `sig` of `nostr verify` | **not safe, fixed.** Hexadecimal was cut two bytes at a time as a string, which panics where the cut falls inside a character. It is read as bytes |
| `trusted-core`: an audit record (`audit.rs`) | safe: every read goes through `get`. Proven |
| `trusted-card`: APDU frames | safe: Lc is one byte, and the length of the APDU is compared with it before the data is sliced. Proven |
| `trusted-firmware`: the manifest | safe: `take` compares what remains. Proven |
| `trusted-nostr`: the event, and the policy document | safe: read by `serde_json`, which stops at its own depth limit. Proven |
| `trusted-sim`: the card surface and the console | safe: a frame is at most 65,535 bytes and is read whole or the connection ends. Proven |
| `trusted-satochip`: a bypass response and a signature | safe. Proven |

Not covered by a test: `firmware/stm32f469/src/board.rs`, the binary's
own UART buffer, which runs only on the board and was read as bounded;
the PKCS#11 entry points, which take the framework's arguments (the PIN
reduction and the digest reduction are tested); the Python demonstration
and the harnesses' own parsers, where a panic is a failed story. And a
bound the profile does not have: a CSR may carry as many SAN names as
fit in the 64 KiB the card takes, and every one is kept, parsed and shown.
Measured once on the host, with an allocator that counts and a scratch
test that is not kept: parsing a CSR of 3,000 names (a request of 45,165
bytes) asked for a peak of 182,993 bytes, before a certificate is built
and beside the request's own two buffers. The firmware's heap is 192 KiB.
A limit on the names is a decision for the profile, not for this pass.

## What the demo proves

`scripts/trusted/demo_cert_issue.py` starts the simulator, generates a
disposable CA and device key, and drives the TCP card surface with a client
written from [apdu.md](apdu.md) alone. It writes machine-readable results to
`build/evidence/results.json`, and screenshots of the device's display.

Every check in the results has one of three outcomes:

- **verified** (`true`): the check was made, and what it checks holds.
- **verified false** (`false`): the check was made, and what it checks does
  not hold: the verifier rejected the signature, or the device answered what
  it must not. These are listed under `failed_checks`.
- **could not verify** (`null`): the check was not made. Its reason is under
  `could_not_verify`, by check: the library the check needs could not be
  imported (`secp256k1` verifies the Nostr signature, and a host may not have
  it), or there was nothing to verify (no signature was issued, or the device
  published no Nostr key).

The exit status is 1 only where a check verified false. A check that could
not run leaves it 0, is said on stderr with its reason, and makes
`all_passed` `null`; `all_passed` is `true` only where every check verified.
So a reader of the status or of the results cannot take a check that was not
made for one that passed, nor for one that failed. Until 2026-12-30 a missing
`secp256k1` was written as `nostr_signature_valid: false` and the
demonstration exited 1, with nothing on stderr: a gap in the host read as an
invalid signature.

Current result (2026-12-30, a host with `secp256k1`): 51 checks, every one
verified, none verified false and none could not verify, `all_passed: true`,
exit status 0. They include:

- `review_accepted`, `certificate_issued`, `openssl_verify_ok`
- `no_signature_before_approval`, `duplicate_approval_refused`
- `reject_no_signature`, `cancel_no_signature`, `local_reject`,
  `local_cancel`
- `policy_reject_wrong_san`, `policy_reject_no_signature`
- `tampered_csr_rejected`, `malformed_der_rejected`, `oversized_rejected`
- `digest_review_accepted`, `digest_no_signature_before_approval`,
  `digest_signature_issued`, `digest_signature_valid`
- `firmware_manifest_review_accepted`,
  `firmware_manifest_no_signature_before_approval`,
  `firmware_manifest_signature_issued`,
  `firmware_manifest_signature_valid`
- `result_cleared_after_cleanup`, `approve_apdu_absent`,
  `malformed_apdu_rejected`, `pin_lockout`
- `nostr_review_accepted`, `nostr_no_signature_before_approval`,
  `nostr_signature_issued`, `nostr_signature_valid`,
  `nostr_policy_reject_wrong_kind`
- certificate fields: subject, SAN, KU, CA:FALSE, P-256, pubkey matches CSR
- `openssl verify -CAfile fixtures/ca_root.pem cert.pem` prints `OK`

Because it shares no code with the Rust client, it also proves that the
protocol is implementable from its documentation.

The three outcomes are held by `scripts/trusted/test_demo_cert_issue.py`
(`python3 scripts/trusted/test_demo_cert_issue.py`, after
`cargo build -p trusted-sim`; the gate does not run it). Against the
simulator it runs the demonstration three times: with `secp256k1` made
unimportable, which writes `nostr_signature_valid: null` with the reason,
says so on stderr and exits 0; with the library rejecting every signature,
which writes `false` and exits 1; and as the host has it, where every check
verifies. A verifier that fails in any other way stops the run: that is a
fault of the script or of the library, not an outcome. Not proven against
the simulator: the `null` a check gets when there was nothing to verify (no
signature issued, no Nostr key published), and the `false` of the digest and
manifest verifiers; for those the rule is checked with verifiers of the
test's own.

The demo's CA and device keys are disposable test keys. The evidence
directory is ignored by git because it contains a private key.

## What the Renode lanes prove

On a host with Renode 1.16.1, `./scripts/renode-smoke.sh` passes and
`./scripts/renode-firmware.sh` passes all of its checks:

- the image boots on an emulated Cortex-M4 and reports on its console;
- it says its boot line again to a console that asks after the boot;
- it makes a key and publishes a P-256 point that the host accepts as one;
- the first record of its audit says how: the key came from `stm32f4-rng`,
  with no reset of that generator and the continuous test passed. Under
  Renode the generator is a model that sets no error flag, so this is the
  firmware's register reads and checks at work on the model's words; it is
  nothing about the chip's generator;
- it refuses a request before the PIN, takes the PIN, and logs it;
- it reviews a digest request and says that the display should show it;
- a finger resting where approve will be before the request arrives, and
  lifted after the review appeared, approves nothing;
- a finger down on approve, with the request replaced by the host under it,
  approves the replacement not when it is lifted; the request signed from
  here is that replacement;
- it signs nothing without approval: committing is `6982`;
- touches that are not a tap approve nothing: one down and up between two
  ticks, the edges of the panel, the gap between the buttons, the pixel
  above approve;
- a finger held on approve for several ticks and then lifted approves it;
- the commit returns a 64-byte `r || s` that verifies, on the host, under the
  key the device published;
- it reviews a certificate request as more than one display page, a tap on
  NEXT turns the page, and after a tap on approve it returns a certificate
  for `router-001.lab.invalid`, signed by the published key;
- it signs a firmware manifest, and the signature verifies under the
  published key;
- it has no Nostr key to publish, as the firmware is built;
- after each signature the audit holds exactly one `sign` record, and every
  record says the clock is no wall clock;
- deauthentication ends the login, and the PIN is needed again;
- the audit records it said over its console form one chain, from a first
  that says zero before it. The check is a second implementation of the
  chain, written in Python from the documentation, and it shows the limit
  too: a record changed on its way is found, and a log cut short at its end
  is not (its head tag is what tells).

The image built without a PIN is checked first (`no_card.py`, 5 checks):
it says at boot that it has no PIN, then why it has no card, and it answers
every line it is sent with that reason and no reply to an instruction. That
part of the firmware is not on the host at all.

The lane fails where it should: against an image with the PIN but without
the touch seam (run on 2026-12-30) 38 of its 52 checks pass and the 14
that need a tap fail, by name, and against an image built before a tap
was tied to its page it fails the two checks above that say so. What the lanes do not model is listed in
[emulation.md](emulation.md): the panel, the touch controller, the SDRAM
controller, USB. They prove the firmware's own logic on an emulated chip,
not the board.

The same session can run on a board, over the ST-LINK serial port, with the
taps made with a finger (`tests/hardware/renode/console.py --port ...`;
the firmware's README has the command). That path has been exercised here
only as far as it can be without a board:
`selftest_serial.py` runs the session over a pseudo-terminal bridged to
Renode, with the image booted before the port was opened (its boot line
missed, as it is after a flash), and the taps asked for as a person would
be asked and then made through the console. It passes 44 checks and reports
the two that need uncontrolled touches as skipped. A PIN the device refuses
ends the session at once with the reason. It has not been run against a
board.

## What the board proves

Run on 2026-12-20, under a window the owner granted, on the F469I-DISCO of
the `f469-specter-film` seat (ST-Link `066FFF505567494867224125`; the device
says `STM32F469I-DISCO` in its boot line; the PCB revision was not read,
nobody being at the board). The image: the panel shape, release, built with
a development PIN, flashed over ST-Link; 142 KiB of flash; its SHA-256:

```text
5715f1d81fd73328d23a4ecfc8076cff5321e138951d6d67aa3920a69c2b19a5  signer-firmware (ELF)
4857f34904b7537f97b178921756b5aa3a8ecf28456ac6336f0c3926cf5cafe6  signer-firmware.bin (flashed)
```

The session ran over the ST-LINK's console at 115200 with nobody at the
board.

What the device said at boot, asked for after the port was opened:

```json
{"event":"boot","board":"STM32F469I-DISCO","version":"0.1.0","profile":"release","heap":true,"panel":true,"pin":true,"touch":true}
```

That line answers three questions the emulator could not: the image boots
on the chip, the SDRAM behind the panel passed its test (no fatal line),
and the touch controller answered.

The session (`console.py --no-renode --port ...`) ran to its end: 40
checks, 27 passed, 13 failed and 2 skipped. Every one of the 13 needs a
finger on the panel ("a tap on approve approves the digest", "commits the
digest", "the signature verifies under the published key", and the same
for the certificate and the manifest): nobody tapped, so nothing was
approved and nothing was signed. The 27 that passed are the ones that
need no finger, and among them the ones that matter most on real
hardware: boots and reports; built with the PIN; the heap answered; the
touch controller answered; says its boot line again when asked; selects
the applet; publishes a P-256 key; refuses a request before the PIN;
takes the PIN, and logs it; reviews a digest request, a certificate
request and a firmware manifest; the display signal shows the review, of
more than one page; the host replaces the request; **no signature
without approval**; deauthenticates on request, and the PIN is needed
again. Two more passed with no finger down at all ("a finger at rest
before the review appeared approves nothing", "a request replaced under
a finger is not approved by its release"): the harness was in its human
mode with Enter fed at each prompt, so they say the device changed no
screen and signed nothing while nobody touched it — true, and less than
their names say. The run was made before `--touch none` existed; that
mode skips them.

The serial question is answered too: twenty pairs of boot-line requests
sent in one write, the second landing while the device answered the
first, and forty boot lines came back. On this board a line sent while
the device is transmitting is received; the loss is the emulator's.

One thing was seen once and is not explained: the first run's answer to
the boot-line request arrived garbled (a byte lost around the 82nd
character) and the session ended on it; the two runs since, and the
forty answers above, were whole. The harness now asks again when an
answer names the boot but does not parse, up to three times.

A window without a person runs `console.py --touch none`: the checks
that need a finger are skipped by name ("no finger at the board"), and
the host ends each request the way a host may, by rejecting it — which
adds a check a person's run has not: that a rejected request signs
nothing and that nothing was signed for it. Read from the lane's run of
2026-12-21: 34 checks pass, 20 are skipped by name, `all_passed: true`.
The Renode lane runs that mode once on every push, so the mode is proved
before a board needs it.

The image above was put back on 2026-12-21, under the owner's word of the
night before ("see if there is a window … test the board through
labgrid"), after the two board support packages' batteries had used the
same board: the same file, `signer-firmware.bin` with the SHA-256 above,
"Flash written and verified". The session in that mode, on that image,
with the harness at `47722b2`, passed 31 checks with the same 20 skipped
by name, `all_passed: true` — so the board carried again the image named
above, and that was read from the board, not assumed. The photographed
run below, later the same day, flashed its own image in its turn.

### 2026-12-21: the panel, photographed

Run again on 2026-12-21, 23:27–23:36Z, on the same seat and board (the
PCB revision again not read: nobody was at the board, and the camera does
not reach the silkscreen). The image: the panel shape, release, built with
a development PIN, flashed over ST-Link with verification; 142 KiB of
flash; its SHA-256:

```text
fd1790786ed7d5bf28f9704a80ecb4d0ba890959359bc5f1bb3ab7ba5de7dd38  signer-firmware (ELF)
33f6781cc1fb4f13918e631c0f2563ec5a83ec308e22590179659b71b70d631d  signer-firmware.bin
```

The build is reproducible: built again from the same tree (`f98e245`,
toolchain 1.100.1) with the same PIN, the ELF is byte for byte the same.

What the device said at boot, read from a port opened before the reset:

```json
{"event":"boot","board":"STM32F469I-DISCO","version":"0.1.0","profile":"release","heap":true,"panel":true,"pin":true,"touch":true}
```

The session ran twice, both times `console.py --no-renode --port ... --touch
none`, both times to its end: **34 checks passed, none failed, 20 skipped
by name** (`all_passed: true`) — the first board run of that mode, and the
count the Renode lane's run of 2026-12-21 gives. The second run added a
pause after each review, so that the bench camera on the seat could
photograph it; the pauses changed no outcome.

**The panel shows what `trusted-display` draws.** Each page the session
put up was photographed — the bench camera on the seat, its method in
`Amperstrand/conwrt-bench`'s `tools/panel-camera.sh` — and is on one sheet,
[`docs/evidence/2026-12-21-board-panel.jpg`](evidence/2026-12-21-board-panel.jpg):
each 1920×1440 frame taken with the lens at two and a half times zoom, turned
upright and scaled, nothing else changed.

| page, as the session reached it | what the panel showed |
|---|---|
| after boot | the title bar **Trusted signer**, the band **Ready**; `Device CA (software key, new at every boot)`; `PIN` |
| the digest request | **Digest signing request**; *Signing key* — id 1, and four bytes of its SHA-256; *Operation* — `Sign a 32-byte digest (always sha256)`; *Digest (hex)* — all 32 bytes, wrapped onto a second line; *Coverage* — `DIGEST ONLY - the terminal has NOT seen any content`; **REJECT** in red, **APPROVE** in green |
| the certificate request | **Certificate issuance request**, the band *Content approval*; *Signing key*, *CA (issuer)*, *Subject CN*, *Subject DN*, *Sans*, *Public key* (`EC P-256`), *Key fingerprint* — wrapped onto two lines; *Validity* — the device's clockless dates, `1970-01-01T…`; *Key usage* — `digitalSignature`; `Page 1/2`; **PREV** greyed, **NEXT** live, **REJECT**, **APPROVE** |
| the firmware manifest | **Firmware release signing**; *Signing key*, *Object*, *Version*, *Image size*, *Image SHA-256* — wrapped onto two lines, *Developer*; the payload in hex; **REJECT**, **APPROVE** |
| after each rejection | **Rejected**; the band **No signature was produced**; `rejected by host (host can only say no)` |

No field was clipped: the long values wrap. The body text is small (the
panel is 480 pixels wide); it reads in a photograph taken at that zoom, and
whether it reads at arm's length is for a person
at the panel to say.

Seen once, and for the owner to judge rather than this page to call right
or wrong: after the session's deauthentication the panel was still on
**Rejected**, the last request's page.

Not shown, because nobody was at the board: a tap. No page beyond the
first of the certificate (NEXT needs a finger), no approval, no signature.

## What is not proven

- That a finger's tap approves on the board: nobody has tapped. The panel
  does show the review — photographed on 2026-12-21, above — and the touch
  controller answers; what a person at the panel judges of legibility,
  angle and flicker, a camera does not show. Taps are tested where the
  primitive lives, in the board support package's own HIL; the signer uses
  that primitive.
- USB/CCID enumeration; a wall clock on the device; a PIN set on the device
  (the board ran a development PIN fixed at build); a hardware-backed key.
- Hardware-backed non-extractability (the demo uses `SoftwareBackend`).
- Secure messaging / PIN confidentiality on the wire.
- Audit storage that cannot be rewritten. The chain in the records finds one
  changed, removed or reordered among those kept; it is not signed, and
  nothing on the device anchors its head. On the host, `audit verify
  --expect-head` refuses a log whose head tag is not one an auditor kept out
  of band. A log cut short at its end still verifies when no tag is
  expected; a log rewritten whole verifies against itself and against any
  tag taken from it, and the `audit.head` written beside an export can be
  rewritten with it (the stories show that one). The firmware's records last
  only until they are read off its console.
- PKCS#11 is a read-only simulator module; production middleware and hardware are not exercised.
- Satochip-backed Nostr keys; OpenPGP signing.
- That the chip's random generator is healthy. The firmware reads it
  through the two checks the reference manual of the STM32F4 leaves to
  software (a word that repeats the one before it; a generator that asks to
  be reset more than `MAX_RESETS` times), refuses to make a key from one
  that fails either, and writes what the generator did in its first audit
  record. Those checks are tested on the host with a scripted generator and
  under Renode with its model of the generator; the register reads at the
  bottom of them have not run on a board since they were written, and no
  check made here is a statistical test of the generator's output: a word
  that differs from the one before it can still be predictable.
- That the device's own timer counts the idle bound, or the session
  timeout, on a board. Both are checked on the host through the console's
  tick, on a clock the test moves. Under Renode the firmware's clock is the
  emulator's model of the chip's timers, and no Renode lane waits out a
  bound: two minutes of emulated time a lane. The lanes show only that a
  session which keeps its APDUs coming is never ended by the idle bound.
  Nothing has run on the board since the bound was written.
- Resistance to physical attacks, fault injection, or side channels.

## Reproducing a specific claim

Each walkthrough page is a transcript of a run, so a claim can be read off
the step that made it and rerun with `cargo test -p signer-stories -- --name
<a scenario's name>`. The pattern is cucumber's own and matches scenario
names only: a *feature's* name as the pattern runs nothing, and says so
with zero scenarios.

- **OpenSSL verification**: [Issue a certificate](stories/issue-a-certificate.md)
  runs `openssl verify -CAfile`; the demo also writes
  `build/evidence/cert.pem.verify.txt`.
- **Digest signature**: [Sign a digest](stories/sign-a-digest.md) converts the
  raw `r||s` to DER with OpenSSL's ASN.1 template and verifies it with the
  OpenSSL CLI against the CA public key.
- **The audit chain**: [Verify the audit log](stories/verify-the-audit-log.md)
  checks a log the device wrote, then one with a record changed, removed or
  reordered, and shows what verifies that should not. The Renode lane
  checks the records a firmware image says over its console, with a second
  implementation of the chain.
- **No host approval**: [Talk to the card directly](stories/talk-to-the-card-directly.md)
  sends INS `0x54` and gets `6D00`, and shows that committing before the
  device approves is `6982`. The demo asserts the same.
- **Result binding**: the demo's `result_cleared_after_cleanup`; after
  `cleanup`, `TT_RESULT_LEN` returns `6985`.
- **Nostr signature**: the story recomputes the event ID and verifies the
  BIP340 signature with libsecp256k1, and `nak verify` when installed. The
  demo repeats both with Python's `secp256k1` package.
- **One signature per approval**: every signing story ends with
  `the device audit log shows 1 approved signing operation`, which counts the
  records in the device's audit log.
- **Standard tooling**: [Use standard HSM tooling](stories/use-standard-hsm-tooling.md)
  shows every command and its output.
- **The firmware on an emulated chip**: `./scripts/renode-firmware.sh`
  prints one line per check; `SIGNER_CONSOLE_TRACE=1` in front of it shows
  every line of the console.
- **The panel on the board**: [the record above](#what-the-board-proves) names
    the image by its hash; the session is `console.py --no-renode --port …`
    under a hold on the seat, and the pages are photographed with the bench
    camera (`Amperstrand/conwrt-bench`, `tools/panel-camera.sh`). The sheet is
    [docs/evidence/2026-12-21-board-panel.jpg](evidence/2026-12-21-board-panel.jpg).
