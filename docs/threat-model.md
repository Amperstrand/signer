# Threat model

Scope: host-verified prototype. **Not claimed**: FIPS/CC certification,
physical tamper resistance, hardware-backed key isolation (the demo uses a
software backend), a trusted display while running on the host, or
production readiness.

## 1. Assets

| asset | prototype location | target hardware location |
|---|---|---|
| CA private key | `SoftwareBackend` memory (extractable) | RDP/PCROP flash sector or JavaCard |
| device key | host-generated, test-only | device |
| session content (CSR/digest) | terminal RAM, zeroized on cleanup | terminal RAM |
| approval binding | terminal RAM | terminal RAM |
| audit log | simulator JSON file: hash-chained, not signed, not anchored | hash-chained flash ring with an anchored head |
| PIN | simulator argument / host input | device PIN pad; never leaves device |

## 2. Trust boundaries

```
untrusted host (apps, middleware, companion client)
   │  APDUs (TCP in the sim; CCID/Escape on hardware)
   ▼
trusted terminal boundary (simulator process today; firmware profile later)
   │  interpreter → policy → authoritative payload → digest → backend
   ▼
backend (software / virtual card / future hardware)     trusted UI (LCD + touch)
```

Everything crossing the first boundary is adversarial. The terminal bounds
it, parses strictly, and rejects what it does not fully understand.

## 3. Adversary goals and controls

| # | adversary goal | control | where |
|---|---|---|---|
| A1 | obtain a certificate for unreviewed content | interpreter + review + approval binding; signing only from `Approved` | `trusted-core` |
| A2 | sign a different request than reviewed (TOCTOU) | approval bound to SHA-256(content, key, mechanism, policy, payload); recomputed before sign | `authz.rs`, `Terminal::sign` |
| A3 | reuse a stale/duplicate approval | state machine + binding; rejected sessions never re-approve | `authz.rs` |
| A4 | crash/bypass with malformed or huge DER | strict bounded walker; `MAX_CONTENT` 64 KiB; chunked reception; explicit rejection | `trusted-ca` |
| A5 | smuggle arbitrary extensions into the cert | only SAN and keyUsage; duplicates rejected; anything else hard-rejected | `trusted-ca` |
| A6 | control validity/serial via host fields | validity from trusted clock and policy; serial from terminal RNG | `trusted-ca` |
| A7 | trick digest path into content-aware claims | digest review says DIGEST ONLY; separate mechanism; no silent fallback | `DigestApplication` |
| A8 | bypass approval and call backend directly | backend is private to `Terminal`; no host-callable sign APDU; no APPROVE APDU | `trusted-core`, `trusted-sim` |
| A9 | replay an issued certificate request | fresh TBS each time (serial + clock); no cert cache | `trusted-ca` |
| A10 | tamper audit log | each record carries the tag of the one before it, and `signer-cli audit verify` names the first line that does not follow, offline. Not signed and not anchored: a log cut short at its end or rewritten whole verifies (§4) on its own; `audit verify --expect-head` refuses it when it is held to a head tag kept out of band | `trusted-core::audit`, `signer-cli audit` |
| A11 | extract CA key through public interfaces | backend exposes public keys only; `NON_EXTRACTABLE` capability; virtual card keeps the scalar private | `trusted-backend` |
| A12 | brute-force PIN | try counter, `6983` lockout; backend enforces | `trusted-backend` |
| A13 | read a previous session's result | result is bound to the exact completed session; cleanup/new session clears it | `trusted-sim` |
| A14 | silently truncate malformed APDUs | strict `Lc`/length checks return `6700` | `trusted-card::apdu` |
| A15 | learn a secret or a signature through `TT_PUBKEY`, which needs no PIN | it returns public points only, changes no state and reaches no backend method that signs; signing still needs `VERIFY` | `trusted-card::apdu` |
| A16 | keep using a login after the host that owns it has finished | `TT_DEAUTH` ends the session, the result and the PIN state on the device, and is recorded; the PKCS#11 module sends it at logout | `Terminal::deauthenticate`, `trusted-pkcs11` |
| A17 | have a request approved that the person never saw, by changing the display while a finger is on approve | a tap is made on one page: the finger must go down on the page it comes up on, and a finger that was down when the page changed taps nothing until it is lifted | `trusted-display::Pointer` |
| A19 | use a login after the host that made it has gone, without a `TT_DEAUTH` | the idle bound: two minutes on the device's own clock without an APDU, with no request open, and the device ends the login itself (the PIN gone, one `expire` record with the decision `idle`); every APDU restarts the bound, a request that is open is the session timeout's, and no host parameter moves either bound. Not a proof that the person who gave the PIN is there while the host keeps sending (§4) | `Terminal::check_idle`, `trusted-card::apdu`, `signer-firmware::Console::tick` |
| A18 | have the device make its key, or a serial number, from a generator that is stuck or asking to be reset | the generator is read through one checked read: a word that repeats the one before it refuses it for good; a fault is recovered from by a reset and counted, and past three resets it is refused for good; what the generator did when the key was made is the device's first audit record. Not a proof of the generator's health (§4) | `trusted-core::rng`, `signer-firmware::device` |

## 4. Explicit gaps

- The simulator runs on the host. An adversary controlling the host controls
  the simulator process. Screenshots prove the flow, not a trusted display.
- `SoftwareBackend` keys are extractable by design. Only
  `VirtualCardBackend` (a simulation) and a future hardware backend model
  non-extractability.
- Audit records are hash-chained, not signed. `signer-cli audit verify`
  finds a record changed, removed or reordered among those kept; a log
  rewritten whole is not found. Nothing anchors the chain's head: a log cut
  short at its end, or with its last record changed, verifies to another
  head tag. So the head tag is a contract on the host side, and not a
  convention: `signer-cli audit export` (and `--evidence-dir`, for a run)
  write a log's head tag beside it when the log is taken, and `audit verify
  --expect-head` refuses a log whose head tag is not the one named, with
  both tags shown ([cli.md](cli.md#holding-a-log-to-its-head-tag)). The
  contract reaches as far as the tag was kept out of band: the `audit.head`
  beside an export can be rewritten with it, and a log rewritten whole from
  its first line verifies against itself and against any tag taken from it.
  The head still has no home on the device. The firmware's records live
  only until they are read off its console, and each boot starts a new
  chain.
- Public keys can be read without the PIN (`TT_PUBKEY`). This is accepted:
  they are public by nature. It does mean the device shows which CA it is
  and which Nostr key it holds to anyone who can reach the card.
- A login is bounded, not attended. A verified PIN lasts until a
  `TT_DEAUTH`, a cleanup, a reset, the session timeout, or two minutes
  without an APDU (A19). What the device cannot know is whether the person
  who gave the PIN is still at it while the host keeps sending: a host at
  the reader that sends anything every two minutes keeps the card unlocked
  for as long as it does, as a smart card stays unlocked while its reader
  is powered. The bound is counted on the firmware's own timer, which under
  Renode is the emulator's model; it has not run on a board.
- The APDU surface is plaintext; no secure messaging yet.
- The PKCS#11 module is a read-only simulator surface: it signs only after the device verifies the PIN, it auto-approves in the simulator, and it is not a production HSM.
- No physical STM32F469 run, no LCD/touch on hardware, and no hardware key
  storage. The firmware image runs under Renode and answers its console
  there; the panel and the touch controller are not modelled.
- A line sent to the firmware's console while it is transmitting is not
  received whole under Renode. The console takes one line at a time for
  that reason; a board has not been tried.
- Long review field values are truncated to 200 bytes in the APDU response;
  the trusted display shows the full value, wrapped and paged.
- The display draws printable ASCII. Any other character in a review (an
  accented letter, another script, a no-break space) is a `?`: visible, but
  not readable. A user who needs to read such content to approve it must
  refuse it. Look-alike characters inside ASCII itself (`O` and `0`, `l` and
  `I`) are not marked.
- The simulator's pictures come from `trusted-display`, the code that will
  drive the panel. They prove the layout, the paging and the touch zones;
  that the panel shows them is not proven until it runs on the board.
- The host chooses when to send a request, so it can change what the
  display shows in the moment before a person begins a tap: the tap is then
  an answer to the new page (A17 covers only a finger that is already
  down). A changed page is redrawn from its title, and a person is expected
  to read the page they tap on; nothing measures how long a page was shown
  before it was approved, and nothing can force a person to look.
- Approve is on every page of a review. A person can approve from the first
  page without turning to the rest: the device does not make anyone read to
  the end, and only says that there is more (`page 1/2` in the footer).
- The random generator's health is not proven. The firmware reads it
  through the two checks the reference manual of the STM32F4 leaves to
  software, refuses to make a key from a generator that fails either, and
  records what the generator did (A18). Those checks are tested with a
  scripted generator and under Renode's model of it; they are not a
  statistical test of its output, and they have not run on the board's
  generator since they were written.

## 5. Design invariants

1. Never let host-supplied bytes become the CA signing digest. The terminal
   builds the TBS and computes SHA-256 over it.
2. For the digest path, never claim content awareness. Label it DIGEST ONLY.
3. Never persist approvals across sessions or approve a session whose review
   was not rendered.
4. Never widen the issuance policy to make a request fit.
5. Never log secrets (keys, PINs). The audit schema has no free-text field
   fed from request bytes.
6. Never let a result outlive its session.
7. Never let a host instruction open the terminal. `TT_DEAUTH` closes it.
8. A tap is made on the page the finger went down on. The host can change
   the page at any moment; it cannot make a finger that went down on one
   page approve another.
9. A login never outlives the host's last APDU by more than the idle bound,
   and nothing the host sends moves the bound.

## 6. Hardware hardening backlog

- RDP level 2 / PCROP-protected key sector; signed bootloader and image
  attestation.
- Audit records that survive: the hash chain is in every record (A10); the
  reserved flash sector, and an anchor for the chain's head, are not.
- Secure messaging (SCP02-style or ECDH+AES).
- The random generator, beyond the checks the manual leaves to software:
  the firmware reads it through those, for its key and its serial numbers,
  and refuses a generator that fails them; what remains is a run on the
  board with that code, and any statistical test of the generator's output,
  which nothing here makes.
- The idle bound on the board's own timer (A19): its logic is the card's,
  tested on the host; the firmware's clock that counts it has run only under
  Renode.
- Independent review of the key-storage and boot paths before production.
