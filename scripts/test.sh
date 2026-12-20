#!/usr/bin/env bash
# Host gate: format, lint, unit/integration tests and user stories, target
# check, demo, and the walkthrough pages the stories render.
set -euo pipefail
cd "$(dirname "$0")/.."
# Keep all cargo output local so the demo can find target/debug/trusted-sim
# even when the user's ~/.cargo/config sets a global target directory.
export CARGO_TARGET_DIR="$PWD/target"

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p trusted-satochip --features mock --all-targets -- -D warnings
# The PKCS#11 client test and the user stories load the built module and
# start the built simulator and CLI.
cargo build --locked -p trusted-sim -p signer-cli -p trusted-pkcs11
cargo test --workspace --locked
cargo test --locked -p trusted-satochip --features mock
cargo check --locked \
    -p trusted-core -p trusted-backend -p trusted-ca -p trusted-firmware \
    -p trusted-nostr -p trusted-ui -p trusted-card -p trusted-display \
    --target thumbv7em-none-eabihf
# The firmware, in both shapes: with the panel, and with the console only.
# It is built with a PIN, made for this run: the PIN is fixed when the image
# is built, and without one there is no card in the image at all (see
# below), so linking would prove half as much.
SIGNER_PIN=$(python3 -c 'import secrets; print("".join(secrets.choice("23456789") for _ in range(6)))')
export SIGNER_PIN
image=target/thumbv7em-none-eabihf/debug/signer-firmware
cargo build --locked -p signer-firmware --target thumbv7em-none-eabihf --bins
cargo build --locked -p signer-firmware --target thumbv7em-none-eabihf --bins \
  --no-default-features
cargo clippy --locked -p signer-firmware --target thumbv7em-none-eabihf --bins -- -D warnings
cargo clippy --locked -p signer-firmware --target thumbv7em-none-eabihf --bins \
  --no-default-features -- -D warnings

# The curve arithmetic an image carries: its function and data symbols, in
# sections the image loads, that are named for a curve crate. A debug build
# leaves `FILE` markers for crates it compiled and dropped; those are not
# code, and are not counted.
curve_code() {
  "$elf_symbols" -sW "$1" \
    | awk '$4 ~ /^(FUNC|OBJECT)$/ && $7 ~ /^[0-9]+$/ { print $8 }' \
    | grep -cE 'p256|ecdsa|primeorder|crypto_bigint|elliptic_curve|secp256k1|kp256' || true
}
elf_symbols=
for tool in readelf llvm-readelf; do
  if command -v "$tool" > /dev/null 2>&1; then elf_symbols=$tool; break; fi
done

# Without a PIN the device has no card to offer, and the card is not in the
# image: there is nothing that could sign, however the device is asked.
# Built with one, the same image has the curve code, which is what makes
# the absence mean something.
if [ -z "$elf_symbols" ]; then
  echo "test.sh: readelf is missing; the image built without a PIN was not checked for curve code"
else
  if [ "$(curve_code "$image")" -eq 0 ]; then
    echo "test.sh: the image built with a PIN carries no curve code; the check below would prove nothing" >&2
    exit 1
  fi
  env -u SIGNER_PIN cargo build --locked -p signer-firmware \
    --target thumbv7em-none-eabihf --bin signer-firmware
  if [ "$(curve_code "$image")" -ne 0 ]; then
    echo "test.sh: the image built without a PIN carries curve code" >&2
    exit 1
  fi
  echo "test.sh: the image built without a PIN carries no curve code"
fi
unset SIGNER_PIN
# The seam that feeds touch samples over the console is tested on the host,
# with the feature it is behind.
cargo test --locked -p signer-firmware --features test-touch
# The page that states how many Rust tests there are is held to the build.
python3 scripts/test-count.py
# Automatic approval and touch samples over the console are features for
# tests only. Neither may reach an image for a board: a host could approve,
# or tap.
if cargo tree --locked -p signer-firmware -e features \
    --target thumbv7em-none-eabihf 2>/dev/null | grep -qE "test-(auto-approve|touch)"; then
  echo "test.sh: the firmware image is built with a test feature" >&2
  exit 1
fi
cargo build --locked -p trusted-sim
python3 scripts/trusted/demo_cert_issue.py
# The walkthrough pages in docs/stories are rendered by the stories. They
# must match a fresh run wherever the reference environment's tools exist.
provider=
for dir in \
  "$(openssl version -modulesdir 2> /dev/null || true)" \
  "$(openssl version -d 2> /dev/null | sed -n 's/^OPENSSLDIR: "\(.*\)"$/\1/p')/ossl-modules" \
  "/usr/lib/$(uname -m)-linux-gnu/ossl-modules" \
  /usr/lib64/ossl-modules /usr/lib/ossl-modules
do
  if [ -n "$dir" ] && [ -e "$dir/pkcs11.so" ]; then
    provider="$dir/pkcs11.so"
    break
  fi
done
if command -v pkcs11-tool > /dev/null 2>&1 && [ -n "$provider" ] \
  && python3 -c 'import cryptography' 2> /dev/null; then
  ./scripts/story-docs.sh --check
else
  ./scripts/story-docs.sh
  echo "test.sh: pkcs11-tool, OpenSSL's pkcs11-provider or Python cryptography is missing;"
  echo "         walkthrough pages were rendered but not compared with docs/stories"
fi
