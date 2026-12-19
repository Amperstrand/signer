# Agent notes

This is a security-sensitive signer. Read `README.md`,
`docs/threat-model.md`, and `docs/verification.md` before changing code.

## Gate

Run `./scripts/test.sh` before pushing. It checks formatting, clippy
(`-D warnings`), all host tests, the STM32F469 target check, the blink
binary link, and the end-to-end demo (OpenSSL + digest + firmware manifest).

## Invariants

- The host is untrusted. It may send bytes, request a review, reject/cancel,
  and fetch a result. It may **not** approve. There is no APPROVE APDU.
- The terminal builds the authoritative bytes to be signed for content-aware
  applications. A digest-only operation is labeled DIGEST ONLY and never
  silently becomes content-aware.
- Approval is bound to app, key, mechanism, content hash, and payload. A
  changed request requires fresh approval.
- Reject/cancel are terminal and never produce a signature.
- A result is bound to the exact completed session; cleanup or a new session
  clears it.
- Do not add a signing path that bypasses `Terminal` or the backend trait.
- Nostr: the device computes the event ID; `id` and `sig` are rejected in
  the input; the event `pubkey` must equal the device key; the policy is
  device configuration, not a host parameter.
- PKCS#11: `trusted-pkcs11` is a thin adapter on `native-pkcs11`. It signs
  a 32-byte digest, once per operation, only after the device verifies the
  PIN, and returns the raw `r || s` of PKCS#11 v2.40 section 2.3.1. It
  auto-approves only in the simulator (`--auto-approve`). Never enable
  auto-approve in a hardware signer build; PKCS#11 has no interactive
  approval, so a real deployment needs a policy that fits that model.
- Do not log keys, PINs, or request content. Audit fields are typed and
  static; no free-text from the request.

## Adding an application

1. Add an `AppId` code and an `Application` implementation.
2. Parse strictly and boundedly; reject unknown fields, non-canonical DER,
  and oversized input.
3. Build the authoritative payload in `review()`; do not sign host-supplied
  bytes unless the UI explicitly says DIGEST ONLY.
4. Add unit tests (good, malformed, policy, signature) and a simulator
   integration test.
5. Update `docs/apdu.md`, `docs/architecture.md`, and
   `docs/verification.md`; add a demo scenario if the flow is user-visible.

## Libraries and tooling

- Prefer a library or tool the ecosystem already uses over a first-party
  equivalent, and say why in the code or docs when you do not.
- Check a dependency's license against GPL-2.0-or-later before adding it.
  Source-available licenses such as BSL-1.1 are not compatible.
- Test interoperability with the real tools, not only with first-party
  code: `pkcs11-tool`, OpenSSL's PKCS#11 provider, the `cryptoki` client.
- Settle behaviour questions against a specification or a reference
  implementation (SoftHSMv2 for PKCS#11), not against memory. The module's
  ECDSA encoding was once "fixed" to DER on a false recollection.
- Record what was chosen, and what was rejected, in `docs/research/`.

## Labgrid

- `scripts/labgrid-status.sh` is read-only. Do not acquire a place, flash,
  power-cycle, or open a console without an owner-authorized hardware window.
- `stm32-ccid` is the F469 CCID/ST-Link seat; `f469-specter-film` is the
  display/camera seat and may be held by another bench. See
  `docs/labgrid.md`.

## Claims

- Host tests and the TCP simulator prove logic and protocol, not hardware.
- `cargo build -p signer-firmware --target thumbv7em-none-eabihf` proves
  the blink binary links; it does not prove the board boots.
- Do not call a key hardware-backed until the storage path is implemented
  and independently reviewed (see `docs/key-storage.md`).
- Do not commit disposable keys or `build/evidence/`; it is ignored because
  the demo writes a private key there.

## License

GPL-2.0-or-later. Keep new first-party crates under the same license unless
the owner explicitly decides otherwise.
