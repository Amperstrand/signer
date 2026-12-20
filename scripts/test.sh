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

# The curve arithmetic an image carries, and the features an image is built
# with: the checks live in scripts/gate-checks.sh, as functions this gate
# calls and scripts/test-gate-checks.sh proves the negative behaviour of.
# shellcheck source=scripts/gate-checks.sh
source "$(dirname "$0")/gate-checks.sh"

# Without a PIN the device has no card to offer, and the card is not in the
# image: there is nothing that could sign, however the device is asked.
# Built with one, the same image has the curve code, which is what makes
# the absence mean something.
if [ -z "$gate_elf_symbols" ]; then
  echo "test.sh: readelf is missing; the image built without a PIN was not checked for curve code"
else
  gate_must_carry_curve "$image" "image built with a PIN" || exit 1
  env -u SIGNER_PIN cargo build --locked -p signer-firmware \
    --target thumbv7em-none-eabihf --bin signer-firmware
  gate_must_not_carry_curve "$image" "image built without a PIN" || exit 1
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
gate_refuse_test_features "$(cargo tree --locked -p signer-firmware -e features \
  --target thumbv7em-none-eabihf 2>/dev/null)" || exit 1
# The checks above are themselves checked: each fails on what it refuses.
bash scripts/test-gate-checks.sh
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
