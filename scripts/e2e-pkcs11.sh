#!/usr/bin/env bash
# End-to-end PKCS#11 test with standard tooling only:
#
#   OpenSC pkcs11-tool ───────────┐
#                                 ├─> libtrusted_pkcs11.so ──> trusted-sim
#   OpenSSL pkcs11-provider ──────┘      (native-pkcs11)
#
# pkcs11-tool lists the token, exports the certificate and signs a digest.
# The OpenSSL CLI verifies every signature against that certificate, and, when
# OpenSSL's PKCS#11 provider is installed, loads the key and runs `openssl ca`
# against it.
#
# The simulator runs with --auto-approve because PKCS#11 has no interactive
# approval step. That is a simulator-only "poor man's HSM" mode; it must never
# be enabled for a hardware signer.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"

if ! command -v pkcs11-tool >/dev/null 2>&1; then
  echo "e2e-pkcs11: pkcs11-tool (opensc) is not installed; skipping"
  exit 0
fi

cargo build --locked -p trusted-sim -p trusted-pkcs11
module="$PWD/target/debug/libtrusted_pkcs11.so"
pin=123456

# The module is a C library: its one required entry point must be exported.
nm -D --defined-only "$module" | grep -q ' C_GetFunctionList$'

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

tool() { pkcs11-tool --module "$module" "$@"; }
device_signatures() { grep -c '"op":"sign"' "$tmp/audit.jsonl" || true; }
step() { echo "== $*"; }

step "pkcs11-tool: token, mechanisms and objects"
tool --show-info --list-slots --list-mechanisms
tool --list-objects --login --pin "$pin"

step "pkcs11-tool: export the CA certificate"
tool --read-object --type cert --id 01 --output-file "$tmp/ca.der"
openssl x509 -inform DER -in "$tmp/ca.der" -pubkey -noout -out "$tmp/ca-pub.pem"

step "pkcs11-tool: sign a digest"
# CKM_ECDSA returns the raw r || s pair of PKCS#11 v2.40 section 2.3.1.
printf 'hello from the signer token\n' > "$tmp/message"
openssl dgst -sha256 -binary -out "$tmp/digest" "$tmp/message"
tool --login --pin "$pin" --sign --mechanism ECDSA \
  --input-file "$tmp/digest" --output-file "$tmp/raw"
[ "$(stat -c %s "$tmp/raw")" = 64 ] || { echo "signature is not 64 bytes"; exit 1; }
[ "$(device_signatures)" = 1 ]

step "OpenSSL: verify it against the certificate"
# X.509 wants DER; convert r and s with OpenSSL's own ASN.1 template.
r=$(xxd -p -c 64 -s 0 -l 32 "$tmp/raw")
s=$(xxd -p -c 64 -s 32 -l 32 "$tmp/raw")
printf 'asn1=SEQUENCE:ecdsa_sig\n\n[ecdsa_sig]\nr=INTEGER:0x%s\ns=INTEGER:0x%s\n' "$r" "$s" > "$tmp/raw.asn1"
openssl asn1parse -genconf "$tmp/raw.asn1" -out "$tmp/message.sig" > /dev/null
openssl dgst -sha256 -verify "$tmp/ca-pub.pem" -signature "$tmp/message.sig" "$tmp/message"

# Locate OpenSSL's PKCS#11 provider the way each packaging convention puts it.
provider=
for dir in \
  "$(openssl version -modulesdir 2> /dev/null || true)" \
  "$(pkg-config --variable=moduledir libcrypto 2> /dev/null || true)" \
  "$(openssl version -d 2> /dev/null | sed -n 's/^OPENSSLDIR: "\(.*\)"$/\1/p')/ossl-modules" \
  "/usr/lib/$(uname -m)-linux-gnu/ossl-modules" \
  /usr/lib64/ossl-modules \
  /usr/lib/ossl-modules
do
  if [ -n "$dir" ] && [ -e "$dir/pkcs11.so" ]; then
    provider="$dir/pkcs11.so"
    break
  fi
done

if [ -n "$provider" ]; then
  step "OpenSSL pkcs11-provider: load the key"
  cat > "$tmp/openssl.cnf" <<EOF
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
module = $provider
pkcs11-module-path = $module
pkcs11-module-token-pin = $pin
activate = 1
EOF
  # PKCS#11 URIs percent-encode the CKA_ID (RFC 7512): %01 is the byte 0x01.
  uri='pkcs11:id=%01;type=private'
  openssl_with_token() { OPENSSL_CONF="$tmp/openssl.cnf" openssl "$@"; }
  openssl_with_token pkey -provider pkcs11 -in "$uri" -noout
  openssl_with_token pkey -provider pkcs11 -pubin -in 'pkcs11:id=%01;type=public' -noout

  step "OpenSSL pkcs11-provider: sign a message and verify it"
  openssl_with_token pkeyutl -provider pkcs11 -inkey "$uri" -sign -rawin \
    -in "$tmp/message" -out "$tmp/provider.sig"
  openssl dgst -sha256 -verify "$tmp/ca-pub.pem" -signature "$tmp/provider.sig" "$tmp/message"
  [ "$(device_signatures)" = 2 ]

  step "OpenSSL pkcs11-provider: issue a certificate with openssl ca"
  openssl req -new -newkey rsa:2048 -nodes -keyout "$tmp/server.key" \
    -subj "/CN=e2e.example.test" -out "$tmp/server.csr" 2> /dev/null
  mkdir -p "$tmp/ca/newcerts"
  touch "$tmp/ca/index.txt"
  echo 1000 > "$tmp/ca/serial"
  cat > "$tmp/ca.cnf" <<EOF
[ca]
default_ca = CA_default

[CA_default]
dir = $tmp/ca
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
serial = \$dir/serial
certificate = $tmp/fixtures/ca_root.pem
private_key = $uri
default_md = sha256
policy = policy_any
x509_extensions = v3
copy_extensions = none
unique_subject = no

[policy_any]
commonName = supplied

[v3]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
  openssl_with_token ca -config "$tmp/ca.cnf" -provider pkcs11 -batch -notext \
    -in "$tmp/server.csr" -out "$tmp/server.pem" -days 365 2> /dev/null
  openssl verify -CAfile "$tmp/fixtures/ca_root.pem" "$tmp/server.pem"
  [ "$(device_signatures)" = 3 ]
else
  echo "e2e-pkcs11: OpenSSL pkcs11-provider is not installed; skipping the OpenSSL CA steps"
fi

step "a wrong PIN is the device's refusal; the right one still works"
if tool --login --pin wrongpin --list-objects > /dev/null 2>&1; then
  echo "a wrong PIN was accepted"
  exit 1
fi
tool --login --pin "$pin" --list-objects > /dev/null

step "every client signature was exactly one device signature"
[ "$(device_signatures)" = "$( [ -e "$tmp/provider.sig" ] && echo 3 || echo 1 )" ]
echo "e2e-pkcs11: ok ($(device_signatures) device signature(s))"
