# OpenPGP signing (design note)

Status: **not implemented**. OpenPGP is a much larger parser surface than
PKCS#10 or a firmware manifest: key packets, user IDs, signature subpackets,
hashed areas, and multiple algorithms. It should be its own application, not
a mode of the CA parser.

## Libraries and prior art (2026-12-19)

| project | role | decision |
|---|---|---|
| `pgp` crate 0.22.1 (rpgp, MIT OR Apache-2.0) | Pure-Rust OpenPGP | Host oracle / future host CLI; std-oriented, too large for firmware |
| `sequoia-openpgp` 2.6.0 (LGPL-2.0-or-later) | Full OpenPGP implementation | Heavy; license review; avoid for embedded |
| `openpgp-card` 0.7.4 (MIT OR Apache-2.0) | OpenPGP card client | Host oracle and card semantics; not a packet signer |
| `openpgp-card-tools` / `rsop-oct` | CLI / SOP for OpenPGP cards | Product UX reference |
| `openpgp-ca` 0.14.1 | OpenPGP CA | Organizational CA patterns; not an embedded signer |
| GnuPG / `sq` | Reference implementations | Independent verification oracle |

Local prior art: `ccid-firmware-rs` has OpenPGP card soak/lifecycle
harnesses (`tests/soak/soak_04_openpgp.py`, `soak_07_gpg.py`,
`tests/hardware/vpcd/test_smartpgp_lifecycle.py`). The only locally tested
applet is SmartPGP built `rsa_up_to_4096` on a J3R180; no local Rust OpenPGP
code exists.

## Minimum viable shape

- Start with one algorithm and do not implement every OpenPGP algorithm.
  The only locally tested OpenPGP applet is SmartPGP built `rsa_up_to_4096`
  on a J3R180, so RSA-2048 is the lowest-risk first target for a card-backed
  path; Ed25519/Curve25519 is a cleaner software target but has no local
  card oracle yet. For a host oracle, use `pgp` or `openpgp-card`; for
  independent verification, use GnuPG or `sq`.
- Parse only the signature packet and the key fingerprint; reject anything
  outside the profile.
- Display key fingerprint, signer user ID, document hash, signature type,
  and creation time. Do not display free-form notation as trusted text.
- Use the same `Application`/`Review`/approval-binding machinery.
- Verify the parsed signature independently on the host before claiming
  compatibility.

## Risks

- Parser complexity and legacy encodings make "strict" expensive.
- OpenPGP's canonical byte layouts are easy to get subtly wrong; independent
  test vectors are mandatory.
- A signer that accepts arbitrary hash algorithms can be downgraded; the
  profile must allowlist algorithms.

No code exists for this yet.
