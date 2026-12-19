#!/usr/bin/env bash
# Optional local Renode smoke test. Renode is not installed in GitHub CI;
# run this on a host with `renode` on PATH.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"

cargo build --locked -p signer-firmware --target thumbv7em-none-eabihf
out=$(timeout 60 renode --disable-gui --console -p tests/hardware/renode/smoke.resc 2>&1)
pc=$(printf '%s\n' "$out" | grep -Eo '0x[0-9a-fA-F]+' | tail -1)
if [ -z "$pc" ]; then
  echo "renode-smoke: no PC in output" >&2
  printf '%s\n' "$out" >&2
  exit 1
fi
python3 - "$pc" <<'PY'
import sys
pc = int(sys.argv[1], 16)
if not (0x08000000 <= pc < 0x08200000):
    raise SystemExit(f"renode-smoke: PC {pc:#x} outside flash")
if pc == 0x080001B9:
    raise SystemExit("renode-smoke: still at the reset handler")
print(f"renode-smoke: PC {pc:#x} in flash, past reset handler")
PY
printf '%s\n' "$out" | tail -12
