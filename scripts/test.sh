#!/usr/bin/env bash
# Host gate: format, lint, unit/integration tests, target check, demo.
set -euo pipefail
cd "$(dirname "$0")/.."
# Keep all cargo output local so the demo can find target/debug/trusted-sim
# even when the user's ~/.cargo/config sets a global target directory.
export CARGO_TARGET_DIR="$PWD/target"

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p trusted-satochip --features mock --all-targets -- -D warnings
# The PKCS#11 client test loads the built module and starts the built simulator.
cargo build --locked -p trusted-sim -p trusted-pkcs11
cargo test --workspace --locked
cargo test --locked -p trusted-satochip --features mock
cargo check --locked \
    -p trusted-core -p trusted-backend -p trusted-ca -p trusted-firmware \
    -p trusted-nostr -p trusted-ui \
    --target thumbv7em-none-eabihf
cargo build --locked -p signer-firmware --target thumbv7em-none-eabihf
cargo clippy --locked -p signer-firmware --target thumbv7em-none-eabihf -- -D warnings
cargo build --locked -p trusted-sim
python3 scripts/trusted/demo_cert_issue.py
./scripts/e2e-nostr.sh
./scripts/e2e-ca.sh
./scripts/e2e-pkcs11.sh
