#!/usr/bin/env bash
# Optional local Renode smoke test. Renode is not installed in GitHub CI;
# run this on a host with `renode` on PATH.
#
# It proves three things about the blink image, and no more: that it comes
# up, that its console works, and that time passes for it. A program counter
# inside the flash would prove none of them on its own: a wait loop that
# never ends has one too.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"

cargo build --locked -p signer-firmware --target thumbv7em-none-eabihf --bin signer-blink
out=$(timeout 120 renode --disable-gui --console -p tests/hardware/renode/smoke.resc 2>&1 || true)
printf '%s\n' "$out" | grep -E "signer-blink|PC|0x[0-9a-fA-F]{8}$" | tail -6
python3 - "$out" <<'PY'
import re, sys

out = sys.argv[1]
problems = []
if "signer-blink: up" not in out:
    problems.append("the image did not say it is up: it did not boot, or its console does not work")
if "signer-blink: alive" not in out:
    problems.append("the image did not say it is alive: no timer interrupt reached it")
if re.search(r"\b(ERROR|Exception|Fault)\b", out):
    problems.append("Renode reported an error")
pcs = re.findall(r"^0x[0-9a-fA-F]{6,8}\s*$", out, re.M)
if not pcs:
    problems.append("no program counter in the output")
else:
    pc = int(pcs[-1], 16)
    if not 0x08000000 <= pc < 0x08200000:
        problems.append(f"program counter {pc:#x} is outside the flash")
if problems:
    for problem in problems:
        print(f"renode-smoke: {problem}", file=sys.stderr)
    print(out[-3000:], file=sys.stderr)
    sys.exit(1)
print("renode-smoke: the blink image boots under Renode, speaks on the console, and keeps time")
PY
