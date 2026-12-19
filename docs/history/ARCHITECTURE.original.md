# ARCHITECTURE.md — Trusted HSM & CA prototype

Status: implemented as described (see REPORT.md for the honest completion matrix).
License of all new crates: GPL-2.0-or-later (matches ccid-firmware-rs).

## 1. Goal shape

A **trusted terminal** runs inside the CCID reader firmware (STM32F469) as an
*optional application profile*. Standard CCID passthrough is untouched when the
profile is disabled (cargo feature `trusted-hsm` off ⇒ zero behavioral change; the
profile only routes a specific AID's APDUs to the terminal). The host computer is
untrusted; content interpretation, authorization, policy enforcement and the
authoritative signing digest are computed on the terminal.

```
Host applications
  → companion client (trusted profile)  [ extension path, content-bearing ]
  → PKCS#11 middleware                  [ standard path, digest-only      ]
  → CCID / PC/SC  (transport)
  → Trusted application dispatcher      (AID router in firmware)
  → Content interpreter                 (trusted-core)
  → Authorization engine                (trusted-core)
  → Trusted display & input             (trusted-ui; pinpad pattern on HW)
  → Local signature preparation         (trusted-ca: policy, TBS, digest)
  → Cryptographic backend               (trusted-backend: virtual card / software / JavaCard)
  → Audit logging                       (trusted-core + host JSON sink)
```

## 2. Crates (all inside this workspace, host-buildable, no_std + alloc)

| crate | std? | contents |
|---|---|---|
| `trusted-core` | no | `Terminal` (dispatcher), authorization state machine, `Interpreter` trait + `ContentView`/coverage model, audit records, trusted clock trait, errors |
| `trusted-backend` | no | `SignBackend` trait; `SoftwareBackend`, `VirtualCardBackend` (in-process ISO-style sign-digest card, keys non-exportable by API), `MockBackend` (failure injection) |
| `trusted-ca` | no | CA application: PKCS#10 parse + PoP verify, issuance policy, authoritative TBSCertificate construction, digest calculation, certificate assembly; `bootstrap_root` for the disposable test CA |
| `trusted-ui` | no | review/result/prompt screen *view model* + selection/paging logic (no drawing) |
| `trusted-sim` | yes (host) | headless terminal simulator: renders view model via embedded-graphics 0.8.2 to PNG, JSON console (stdin/stdout), TCP APDU card surface (VPCD-shaped framing), audit JSON sink, bootstrap of disposable CA fixtures |
| `trusted-pkcs11` | yes (host) | minimal PKCS#11 2.40 provider (cdylib) proxying to the simulator's card surface over TCP; exercised with python-pkcs11 |

Dependency policy: crypto and DER come from RustCrypto (`p256` 0.14, `sha2`
0.11, `ecdsa` 0.17, `der` 0.8, `x509-cert` 0.3) — no primitives implemented here.
`embedded-graphics` 0.8.2 + `png` (host feature) for rendering; `base64ct` for
PEM output. All Apache-2.0/MIT-compatible (see PRIOR-ART.md §8).

## 3. Responsibilities kept separate (logical boundaries)

1. **Transport** — APDUs arrive via (a) firmware CCID seam (real HW), (b) the
   simulator's TCP card surface (this session), (c) direct in-process calls
   (Rust tests). Transport never mutates requests.
2. **Content interpretation** — `Interpreter` impls turn opaque bytes into a
   `ContentView`: ordered display fields, coverage declaration, assumptions,
   SHA-256 content fingerprint. The first interpreter is `CsrInterpreter`
   (PKCS#10). `RawDigest` interpreter exists to make digest-only semantics
   *explicit* (a digest op is never presented as content-aware).
3. **Signature format construction** — `trusted-ca` builds the authoritative
   TBSCertificate and the final Certificate; interpreters/policy never produce
   the signing input themselves.
4. **Authorization & policy** — state machine (below) + `IssuancePolicy`; the
   approval is bound to the request, not to the screen.
5. **Cryptographic backend** — `SignBackend` trait; implementations differ in
   trust: `MockBackend` (test double) < `SoftwareBackend` (host keys) <
   `VirtualCardBackend` (simulated non-extractable card) < future `JavaCard
   backend` (physical non-extractable). Capabilities per key are explicit
   (`SIGN`, `NON_EXTRACTABLE`) following the YubiHSM2 capability pattern.
6. **Display & input** — `trusted-ui` view model is pure logic; the renderer
   (sim today, BSP LCD on HW) only draws it; approval is a UI event that must
   reference the reviewed session.
7. **Audit logging** — structured records appended by the terminal; sinks are
   pluggable (in-memory ring in core; JSON lines in the sim).

## 4. Authorization state machine (Milestone B)

States: `Idle → Receiving(total,received) → Reviewing → (Approved | Rejected |
Cancelled) → Signing → Completed/Failed`. Rules enforced in code (see
`trusted-core/src/authz.rs`):

- **Bounded reception**: `TT_BEGIN` declares total length; > `MAX_CONTENT`
  (default 64 KiB) rejected immediately; chunks only accepted in `Receiving`;
  `TT_REVIEW` only from `Receiving` with `received == total`.
- **Review**: `TT_REVIEW` runs the interpreter → `ContentView`; the review page
  set + content fingerprint is returned to the caller and stored.
- **Approval binding**: `approve()` computes
  `bound = SHA256(domain ‖ app ‖ key_id ‖ mechanism ‖ policy_digest ‖ content_hash
  ‖ total_len ‖ review_digest)` and stores it in the session. Signing recomputes
  the binding; **any mismatch = `Error::ApprovalMismatch`, no signature**. A
  changed request ⇒ different content_hash ⇒ fresh approval is mandatory.
- **No signature before approval**; `reject`/`cancel` move to terminal states
  that yield no signature ever; re-approval of a rejected session is refused
  (duplicate/stale approval tokens are rejected by seq check).
- **Single active session**; a new `TT_BEGIN` cancels the old one (explicit
  cancel semantics preserved in audit).
- **Cleanup**: explicit `TT_CANCEL`, timeout (sim clock), or completion clears
  buffers (content zeroized via `zeroize` on drop in host backends).

Test-only approval injection is gated by `feature = "test-approve"` and lives in
`trusted-sim` only — production firmware builds never include it (grep-able:
`cfg(feature = "test-approve")`).

## 5. Milestone C data flow (certificate issuance)

1. Host (untrusted) generates device key + PKCS#10 CSR (Python `cryptography`).
2. `TT_BEGIN(app=CA_ISSUANCE, total)` → `TT_CHUNK*` → `TT_REVIEW`.
3. `CsrInterpreter`: `CertReq::from_der` (canonical DER enforced by `der`),
   PoP verify = SHA-256(re-encoded `CertReqInfo`) against CSR SPKI (P-256 only),
   subject/SAN/extension-request extraction.
4. `IssuancePolicy` decides: end-entity only; subject pattern
   `CN=<label>.<allowed-suffix>`; SAN DNS within allowed suffix; key alg
   allowlist (EC P-256); requested KU ⊆ {digitalSignature}; validity ≤
   `max_validity_days` (clamped to policy, not to host's wish); extension
   requests other than SAN/KU ⇒ hard reject (`Error::UnsupportedExtension`);
   anything unparseable ⇒ reject, never "silently simplified".
5. Authoritative construction: TBSCertificate built from CA identity, policy
   serial (per-issuance monotonic counter ‖ random 8 B), validity from the
   **trusted clock** (never a host timestamp), CSR SPKI, policy KU, BC EE,
   SKI/AKI. `Builder::finalize()` gives the canonical TBS DER.
6. Review screen shows: CA identity, subject, SANs, SPKI algorithm, SPKI
   SHA-256 fingerprint, validity window, key usage, end-entity flag, plus the
   coverage declaration ("full CSR content reviewed; certificate fields are
   authoritative from policy").
7. `TT_APPROVE` → binding stored → digest = SHA-256(TBS DER) →
   `backend.sign(key_id, DIGEST_SHA256_ECDSA, digest)` (RFC6979; no RNG needed
   on-device) → assemble Certificate (TBS ‖ alg ‖ BIT STRING sig) → DER/PEM out
   via `TT_RESULT_*`.

The host never controls the signing digest: the digest is computed over the
terminal-constructed TBS only. A digest-only op (PKCS#11 `CKM_ECDSA`) is always
labeled "digest approval" in UI + audit.

## 6. Profile APDU surface (Trusted Terminal Profile, TTP)

AID `F0 54 54 50 01`; CLA 0x80 (proprietary). All multi-byte ints big-endian.

| APDU | INS | P1/P2 | data | response |
|---|---|---|---|---|
| SELECT AID | (00 A4 04 00) | — | AID | FCI: version, max chunk 255, flags |
| VERIFY | 0x20 | 00 00 | 6-digit ASCII PIN, padded | 9000 / 63C<n> / 6983 locked |
| TT_BEGIN | 0x50 | app_id 00 | u32 total length | u32 session id |
| TT_CHUNK | 0x51 | 00 00 | ≤255 B content | 9000 |
| TT_REVIEW | 0x52 | page 00 | — | u8 pages ‖ fingerprint(32) ‖ fields TLV(c,n,v) |
| TT_APPROVE | 0x54 | 00 00 | — | 9000 |
| TT_REJECT | 0x55 | 00 00 | — | 9000 |
| TT_CANCEL | 0x56 | 00 00 | — | 9000 |
| TT_RESULT_LEN | 0x58 | 00 00 | — | u8 state ‖ u32 length |
| TT_RESULT_CHUNK | 0x59 | offset u16 | Le | chunk |
| TT_SIGN_DIGEST | 0x60 | key_id 00 | 32 B digest | 64 B raw r‖s |
| TT_STATUS | 0x5A | 00 00 | — | state byte |

SW mapping: 6A80 wrong state/malformed (with cause), 6A86 bad P1P2, 6982 PIN not
verified, 6985 request rejected by policy, 6D00 unknown INS, 6700 bad Lc.
These shapes follow the libccid bError contract documented in
docs/PCSC_HOST_CONTRACT_AUDIT.md so pcscd never sees malformed status.

Digest operations (`TT_SIGN_DIGEST`) are *separate* from the CA profile and
require PIN + an explicit approve step of the digest fingerprint
("Digest approval — no content semantics"). Silence is never substituted for
either path.

## 7. Firmware integration seam (real HW)

Interception point options identified in the upstream code:

- `crates/ccid-core/src/handler.rs` — `apdu_pipeline`/`handle_xfr_block_contact`
  already has profile-gated branches (`ReaderProfile::PSEUDO_APDUS`, PPS echo,
  `PC_to_RDR_Secure` PIN interception). Precedent exists for on-device APDU
  construction (`VerifyApduBuilder`) and firmware-initiated card traffic
  (`app_enum.rs::transmit_counted`).
- Firmware-local: `firmware/ccid-firmware/src/ccid_core.rs::CcidMessageHandler::
  handle_message` — the cleanest seam: a `trusted-hsm` feature-gated check that
  matches profile APDUs **before** `delegate_to_core()` and answers via the
  terminal, leaving every other APDU untouched (standard passthrough preserved).

Display/input: the pinpad module's `AppMode` FSM + embedded-graphics UI
(`pinpad/ui.rs`) is the pattern for the trusted review screen on HW; the review
view model in `trusted-ui` is renderer-agnostic. Keys: `docs/
SECURITY_AND_BOOTLOADER.md` reserves flash sectors for key storage — the CA key
would live there behind RDP/PCROP with the backend trait unchanged.

## 8. Testing strategy

- Rust unit/integration tests per crate (incl. negative paths, property-style
  loops for bounded parsers, state-transition exhaustion).
- Host end-to-end: `scripts/trusted/demo_cert_issue.py` drives the simulator's
  TCP card surface with the Python companion client, then verifies with OpenSSL.
- PKCS#11: `trusted-pkcs11` cdylib + python-pkcs11 (see INTEROPERABILITY.md).
- Embedded: `cargo build --target thumbv7em-none-eabihf` for the no_std crates
  (proof of STM32F469 suitability); sizes recorded in EVIDENCE.md.

## 9. Licensing note

New crates: GPL-2.0-or-later (workspace standard). RustCrypto deps are
Apache-2.0 OR MIT (GPLv2-or-later compatible via the or-later clause).
specte-rs patterns (Canvas/PNG dump, JSON console) re-implemented, not copied
(BLOCKERS.md B5). No AGPL code (Pico HSM, Satochip) used.
