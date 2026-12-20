#!/usr/bin/env bash
# Optional local Renode lane for the board's way of using the session: over a
# serial port, with the taps asked for as a person is asked. Without a board
# the port is a pseudo-terminal bridged to Renode's console, and the image
# boots before the port is opened, as it does after a flash. What that
# proves, and what it does not, is in tests/hardware/renode/selftest_serial.py
# and docs/verification.md.
#
# The PIN is made for this run, for an image that exists for this run.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"

if ! command -v renode > /dev/null 2>&1; then
  echo "renode-serial: renode is not installed" >&2
  exit 2
fi
SIGNER_PIN=$(python3 -c 'import secrets; print("".join(secrets.choice("23456789") for _ in range(6)))')
export SIGNER_PIN

cargo build --release --locked -q -p signer-firmware \
  --target thumbv7em-none-eabihf --no-default-features --features test-touch
python3 tests/hardware/renode/selftest_serial.py \
  target/thumbv7em-none-eabihf/release/signer-firmware
