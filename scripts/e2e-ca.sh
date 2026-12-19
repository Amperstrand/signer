#!/usr/bin/env bash
# End-to-end CLI test: signer-cli ca issue -> OpenSSL verification.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"

cargo build --locked -p trusted-sim -p signer-cli
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

python3 - "$tmp/csr.der" <<'PY'
import sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

key = ec.generate_private_key(ec.SECP256R1())
csr = (
    x509.CertificateSigningRequestBuilder()
    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "router-001.lab.invalid")]))
    .add_extension(x509.SubjectAlternativeName([x509.DNSName("router-001.lab.invalid")]), critical=False)
    .add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    .sign(key, hashes.SHA256())
)
with open(sys.argv[1], "wb") as f:
    f.write(csr.public_bytes(serialization.Encoding.DER))
PY

target/debug/signer-cli ca issue \
  --csr "$tmp/csr.der" --out "$tmp/cert.der" --json > "$tmp/ca.json"

python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ca_root"])' "$tmp/ca.json" > "$tmp/ca_root.pem"
openssl x509 -inform DER -in "$tmp/cert.der" -out "$tmp/cert.pem"
openssl verify -CAfile "$tmp/ca_root.pem" "$tmp/cert.pem"
openssl x509 -in "$tmp/cert.pem" -noout -subject -issuer -dates
python3 - "$tmp/ca.json" <<'PY'
import json, sys
ca = json.load(open(sys.argv[1]))
assert ca["certificate_len"] > 100, ca
assert ca["ca_root"].startswith("-----BEGIN CERTIFICATE-----"), ca
print("e2e-ca: certificate issued through signer-cli and verified by OpenSSL")
PY
