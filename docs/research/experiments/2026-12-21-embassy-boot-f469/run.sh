#!/usr/bin/env bash
# Build the bootloader and the two applications, run them on an emulated
# STM32F469I-DISCO, and check what the emulator says. Needs Renode 1.16.1 on
# the PATH, the rustup toolchain the repository pins, and its llvm-tools
# component (for objcopy).
#
#     docs/research/experiments/2026-12-21-embassy-boot-f469/run.sh
#
# It prints what the device said on its console and what the emulator held at
# the end, and exits non-zero when any of it is not as the README says.
set -euo pipefail
cd "$(dirname "$0")"
export CARGO_TARGET_DIR="$PWD/target"
target=thumbv7em-none-eabihf
mkdir -p target/images

if ! command -v renode > /dev/null 2>&1; then
  echo "embassy-boot-f469: renode is not installed" >&2
  exit 2
fi
cargo fmt --all -- --check
cargo build --locked --release -q -p boot

# The applications go into flash as raw binaries, at the addresses the probe
# chooses: v2's is not the one it is linked for. Each is taken from the build
# before the other is built over it.
sysroot="$(rustc --print sysroot)"
host="$(rustc -vV | sed -n 's/^host: //p')"
bin="$sysroot/lib/rustlib/$host/bin"
# rustup's llvm-tools component names it llvm-objcopy; cargo-binutils, which
# needs the same component, installs rust-objcopy beside it.
objcopy=
for candidate in "$bin/llvm-objcopy" "$bin/rust-objcopy"; do
  if [ -x "$candidate" ]; then
    objcopy="$candidate"
    break
  fi
done
if [ -z "$objcopy" ]; then
  echo "embassy-boot-f469: no llvm-objcopy in $bin (rustup component llvm-tools)" >&2
  exit 2
fi
# The toolchain's LLVM tools load their own shared libraries from the
# toolchain's lib directory, which rustup does not put on the loader's path.
export LD_LIBRARY_PATH="$sysroot/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cargo build --locked --release -q -p app
"$objcopy" -O binary "target/$target/release/app" target/images/app-v1.bin
cargo build --locked --release -q -p app --features v2
"$objcopy" -O binary "target/$target/release/app" target/images/app-v2.bin

out="$(timeout 180 renode --disable-gui --console -p probe.resc 2>&1 || true)"
printf '%s\n' "$out" > target/renode.log
sed 's/\x1b\[[0-9;]*m//g' target/renode.log | grep -E 'usart3:' \
  | sed 's/\[host:[^]]*\] //; s/^[0-9:. ]*\[INFO\] usart3: //'

# How much flash each takes, read from the ELF with readelf when it is
# installed: a convenience, not part of the verdict.
if command -v readelf > /dev/null 2>&1; then
  for image in boot app; do
    readelf -S -W "target/$target/release/$image" | python3 -c '
import re, sys
total = 0
for line in sys.stdin:
    parts = line.split()
    if ".vector_table" in parts or ".text" in parts or ".rodata" in parts or ".data" in parts:
        if "PROGBITS" not in parts:
            continue
        at = parts.index("PROGBITS")
        total += int(parts[at + 3], 16)
print(total)' | awk -v image="$image" '{ printf "%s: %d bytes of flash\n", image, $1 }'
  done
fi

python3 - target/renode.log <<'PY' || exit 1
import re, sys

text = re.sub(r"\x1b\[[0-9;]*m", "", open(sys.argv[1], encoding="utf-8", errors="replace").read())
said = [m.group(1) for m in re.finditer(r"usart3: (?:\[host:[^\]]*\] )?(.*)", text)]
problems = []
expected = [
    "BOOTLOADER: nothing to do, booting the application",
    "APPLICATION v1: running for the first time; marking the DFU slot as an update and starting again from the bootloader",
    "BOOTLOADER: an update was pending; the two slots are swapped, booting what is now in the active one",
    "APPLICATION v2: TRIAL boot, after the swap; I do not confirm myself, and start again from the bootloader",
    "BOOTLOADER: an update was pending; the two slots are swapped, booting what is now in the active one",
    "APPLICATION v1: I am back: the trial was not confirmed and the bootloader reverted to me",
    "APPLICATION v1: I confirm myself; nothing more to do",
]
if said != expected:
    problems.append("the console did not say exactly this, in this order: " + repr(said))
if "[ERROR]" in text:
    problems.append("Renode reported an error")


def after(label):
    at = text.index(label)
    return re.findall(r"^0x([0-9A-Fa-f]+)\s*$", text[at:], re.M)


# One heading, two values: the panic word, then the program counter.
boot = after("a panic's line number")
panic, pc = boot[:1], boot[1:2]
state = after("the state partition")
if not panic or int(panic[0], 16) != 0:
    problems.append("a program panicked: " + repr(panic[:1]))
if not pc or not 0x08040000 <= int(pc[0], 16) < 0x08080000:
    problems.append("the CPU is not in the application: " + repr(pc[:1]))
if (len(state) < 6 or state[0].upper() != "D0D0D0D0"
        or any(word.upper() != "FFFFFFFF" for word in state[1:6])):
    problems.append("the state partition is not 'boot' with its progress erased: " + repr(state[:6]))
if problems:
    for problem in problems:
        print("embassy-boot-f469: " + problem, file=sys.stderr)
    sys.exit(1)
print("embassy-boot-f469: no panic; the CPU is in the application; the state partition says boot, its progress erased")
PY
echo "embassy-boot-f469: embassy-boot swapped an application in, put the old one back after an unconfirmed trial, and settled: on an emulated chip"
