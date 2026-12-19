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
cargo build --locked -p signer-firmware --target thumbv7em-none-eabihf
cargo clippy --locked -p signer-firmware --target thumbv7em-none-eabihf -- -D warnings
# Automatic approval is a feature of the card that only the simulator may
# enable. Nothing that reaches the firmware's image may turn it on.
if cargo tree --locked -p signer-firmware -e features \
    --target thumbv7em-none-eabihf 2>/dev/null | grep -q test-auto-approve; then
  echo "test.sh: the firmware image is built with trusted-card/test-auto-approve" >&2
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
