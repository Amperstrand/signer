#!/usr/bin/env bash
# Optional local Renode lane for the signer firmware itself. Renode is not
# installed in GitHub CI; run this on a host with `renode` on PATH.
#
# It runs the firmware image on an emulated Cortex-M4 with the chip's clock
# controller, random generator, timer and UART modelled, and nothing else:
# the display and the touch controller are not modelled, so the image is
# built without the panel and with `test-touch`, and the test feeds touch
# samples over the console. What that proves, and what it does not, is in
# tests/hardware/renode/console.py and docs/verification.md.
#
# The PIN is made for this run, for a key that exists for this run.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"

if ! command -v renode > /dev/null 2>&1; then
  echo "renode-firmware: renode is not installed" >&2
  exit 2
fi
SIGNER_PIN=$(python3 -c 'import secrets; print("".join(secrets.choice("23456789") for _ in range(6)))')
export SIGNER_PIN

cargo build --release --locked -p signer-firmware \
  --target thumbv7em-none-eabihf --no-default-features --features test-touch
python3 tests/hardware/renode/console.py \
  target/thumbv7em-none-eabihf/release/signer-firmware
