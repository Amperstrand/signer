#!/usr/bin/env bash
# End-to-end PKCS#11 test: pkcs11-tool -> trusted-pkcs11 -> trusted-sim.
# Requires OpenSC's pkcs11-tool. The simulator runs with --auto-approve
# because PKCS#11 has no interactive approval step; this is a simulator-only
# poor-man's-HSM compatibility mode.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"

if ! command -v pkcs11-tool >/dev/null 2>&1; then
  echo "e2e-pkcs11: pkcs11-tool not installed; skipping"
  exit 0
fi

cargo build --locked -p trusted-sim -p trusted-pkcs11
tmp=$(mktemp -d)
trap 'cleanup' EXIT
port=$(python3 - <<'PY'
import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()
PY
)
mkdir -p "$tmp/fixtures"
mkfifo "$tmp/console"

cleanup() {
  [ -n "${sim_pid:-}" ] && kill "$sim_pid" 2>/dev/null || true
  exec 3>&- 2>/dev/null || true
  rm -rf "$tmp"
}

target/debug/trusted-sim \
  --card-port "$port" \
  --fixtures "$tmp/fixtures" \
  --audit "$tmp/audit.jsonl" \
  --auto-approve < "$tmp/console" > "$tmp/sim.out" 2> "$tmp/sim.err" &
sim_pid=$!
exec 3> "$tmp/console"

python3 - "$port" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
for _ in range(100):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
        break
    except OSError:
        time.sleep(0.05)
else:
    raise SystemExit("simulator card surface did not come up")
PY

export SIGNER_SIM_PORT="$port"
export SIGNER_SIM_FIXTURES="$tmp/fixtures"
module=target/debug/libtrusted_pkcs11.so

pkcs11-tool --module "$module" --show-info --list-slots --list-mechanisms
pkcs11-tool --module "$module" --list-objects --login --pin 123456

echo -n "hello from pkcs11 e2e" > "$tmp/data.bin"
pkcs11-tool --module "$module" --login --pin 123456 \
  --sign --mechanism ECDSA-SHA256 \
  --input-file "$tmp/data.bin" --output-file "$tmp/sig.bin"

# A separate process must see the same token/key identity.
pkcs11-tool --module "$module" --login --pin 123456 \
  --verify --mechanism ECDSA-SHA256 \
  --input-file "$tmp/data.bin" --signature-file "$tmp/sig.bin"

pkcs11-tool --module "$module" --login --pin 123456 \
  --read-object --type cert --id 01 --output-file "$tmp/cert.der"

python3 - "$tmp/cert.der" "$tmp/data.bin" "$tmp/sig.bin" <<'PY'
import sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature
from cryptography.exceptions import InvalidSignature

cert = x509.load_der_x509_certificate(open(sys.argv[1], "rb").read())
raw = open(sys.argv[3], "rb").read()
sig = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
try:
    cert.public_key().verify(sig, open(sys.argv[2], "rb").read(), ec.ECDSA(hashes.SHA256()))
except InvalidSignature:
    raise SystemExit("certificate public key did not verify the PKCS#11 signature")
print("e2e-pkcs11: pkcs11-tool sign/verify and certificate public key agree")
PY
