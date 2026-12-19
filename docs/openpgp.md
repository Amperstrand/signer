# OpenPGP signing (design note)

Status: **not implemented**. OpenPGP is a much larger parser surface than
PKCS#10 or a firmware manifest: key packets, user IDs, signature subpackets,
hashed areas, and multiple algorithms. It should be its own application, not
a mode of the CA parser.

## Minimum viable shape

- Start with one algorithm and do not implement every OpenPGP algorithm.
  The only locally tested OpenPGP applet is SmartPGP built `rsa_up_to_4096`
  on a J3R180, so RSA-2048 is the lowest-risk first target for a card-backed
  path; Ed25519/Curve25519 is a cleaner software target but has no local
  card oracle yet.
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
