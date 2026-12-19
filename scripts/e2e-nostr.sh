#!/usr/bin/env bash
# End-to-end CLI test: signer-cli -> trusted-sim -> signed Nostr event and
# P-256 digest signature, independently verified on the host.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"

cargo build --locked -p trusted-sim -p signer-cli
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

python3 - "$tmp/event.json" <<'PY'
import json, sys, time
event = {
    "pubkey": "00" * 32,
    "created_at": int(time.time()),
    "kind": 1,
    "tags": [["t", "signer"], ["client", "signer-cli"]],
    "content": "Hello from signer-cli e2e",
}
with open(sys.argv[1], "w") as f:
    json.dump(event, f)
PY

target/debug/signer-cli keys --json > "$tmp/keys.json"
target/debug/signer-cli nostr sign \
  --event "$tmp/event.json" --set-pubkey --json > "$tmp/signed.json"

target/debug/signer-cli nostr verify --event "$tmp/signed.json" --json > "$tmp/verify.json"

# Optional third-party oracle: nak verify checks id + BIP340 signature.
if command -v nak >/dev/null 2>&1; then
  python3 -c 'import json,sys; json.dump(json.load(open(sys.argv[1]))["event"], sys.stdout)' "$tmp/signed.json" | nak verify
fi

target/debug/signer-cli digest \
  --hash 0000000000000000000000000000000000000000000000000000000000000001 \
  --json > "$tmp/digest.json"

python3 - "$tmp/signed.json" "$tmp/digest.json" "$tmp/keys.json" "$tmp/verify.json" <<'PY'
import hashlib, json, sys
import bech32
import secp256k1
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

keys = json.load(open(sys.argv[3]))["keys"]
assert {k["key_id"] for k in keys} == {1, 2}, keys
assert any(k["key_id"] == 2 and k["algorithm"].startswith("secp256k1") for k in keys), keys
verified = json.load(open(sys.argv[4]))
assert verified["verified"] is True, verified
signed = json.load(open(sys.argv[1]))
event = signed["event"]
canonical = json.dumps(
    [0, event["pubkey"], event["created_at"], event["kind"], event["tags"], event["content"]],
    separators=(",", ":"), ensure_ascii=False,
).encode()
event_id = hashlib.sha256(canonical).digest()
assert event["id"] == event_id.hex(), "event id mismatch"
pk = secp256k1.PublicKey(b"\x02" + bytes.fromhex(event["pubkey"]), True)
assert pk.schnorr_verify(event_id, bytes.fromhex(event["sig"]), None, True), "nostr schnorr verify failed"
assert signed["verified"] is True
assert signed["npub"].startswith("npub1")
assert signed["note"].startswith("note1")
hrp, data = bech32.bech32_decode(signed["npub"])
assert hrp == "npub" and bytes(bech32.convertbits(data, 5, 8, False)) == bytes.fromhex(event["pubkey"])
hrp, data = bech32.bech32_decode(signed["note"])
assert hrp == "note" and bytes(bech32.convertbits(data, 5, 8, False)) == event_id
review_values = " ".join(f["value"] for f in signed["review"])
assert event["content"] in review_values, "content not shown in review"

digest = json.load(open(sys.argv[2]))
sig = bytes.fromhex(digest["signature"])
ca = bytes.fromhex(digest["ca_pubkey"])
key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ca)
r = int.from_bytes(sig[:32], "big")
s = int.from_bytes(sig[32:], "big")
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
der = encode_dss_signature(r, s)
try:
    key.verify(der, bytes.fromhex(digest["hash"]), ec.ECDSA(Prehashed(hashes.SHA256())))
except InvalidSignature:
    raise SystemExit("P-256 digest signature verify failed")

print("e2e-nostr: Nostr event id, BIP340 signature, npub/note, review content, and P-256 digest signature verified")
PY
