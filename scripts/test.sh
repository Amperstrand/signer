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
cargo build --locked -p signer-firmware --target thumbv7em-none-eabihf --bins
cargo build --locked -p signer-firmware --target thumbv7em-none-eabihf --bins \
  --no-default-features
cargo clippy --locked -p signer-firmware --target thumbv7em-none-eabihf --bins -- -D warnings
cargo clippy --locked -p signer-firmware --target thumbv7em-none-eabihf --bins \
  --no-default-features -- -D warnings
# The seam that feeds touch samples over the console is tested on the host,
# with the feature it is behind.
cargo test --locked -p signer-firmware --features test-touch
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
