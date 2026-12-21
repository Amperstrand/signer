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
#
# Two images run: first the one built without a PIN, which must say that it
# has no card to offer and keep saying so (no_card.py); then the one with
# the PIN, which plays the session (console.py) and signs through ten more
# rounds on the same device (soak.py). The image left on disk is the
# second, with a PIN nobody outside this run knows.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"

if ! command -v renode > /dev/null 2>&1; then
  echo "renode-firmware: renode is not installed" >&2
  exit 2
fi
image=target/thumbv7em-none-eabihf/release/signer-firmware
build() {
  env "$@" cargo build --release --locked -q -p signer-firmware \
    --target thumbv7em-none-eabihf --no-default-features --features test-touch
}

echo "renode-firmware: the image built without a PIN"
build -u SIGNER_PIN
python3 tests/hardware/renode/no_card.py "$image"

SIGNER_PIN=$(python3 -c 'import secrets; print("".join(secrets.choice("23456789") for _ in range(6)))')
export SIGNER_PIN
echo "renode-firmware: the image built with a PIN made for this run"
build SIGNER_PIN="$SIGNER_PIN"
python3 tests/hardware/renode/console.py "$image"

echo "renode-firmware: the same session with nobody at the board (--touch none)"
# The mode an unattended window runs in: the checks that need a finger are
# skipped by name, nothing fails, and the session ends cleanly. Proved here
# so that the board run that uses it is not the first time it runs.
python3 tests/hardware/renode/console.py --touch none "$image"

echo "renode-firmware: ten rounds of signing more on the same device"
python3 tests/hardware/renode/soak.py "$image" 10

# The soak's own negative, so that it is not a judge on parole: with a finger
# whose first tap of every request lands on no button, it must pass and count
# one retap per signature; with a finger no tap of which lands on one, it
# must fail saying the screen is still a review with the PIN valid: a tap not
# seen, which is not a session timed out. Both seen 2026-12-21, after `main`
# and a two-line pull request each failed a round with 6982 and said no more.
echo "renode-firmware: the soak's own negative: a finger that cannot tap"
python3 tests/hardware/renode/soak.py "$image" 3 --finger first | python3 -c '
import json, sys
run = json.loads(sys.stdin.read().strip().splitlines()[-1])
sys.exit(0 if run["all_passed"] and run["retapped"] == sum(run["signed"].values()) else 1)
' || { echo "renode-firmware: a missed first tap was not retapped once per signature: $?" >&2; exit 1; }
echo "renode-firmware: a missed first tap is retapped once per signature, and counted"
# That run fails by design, and exits 1: kept (`|| true`), or set -e would end
# the lane here without a word.
missed=$(python3 tests/hardware/renode/soak.py "$image" 3 --finger never 2>/dev/null | tail -1 || true)
if ! grep -q "'screen': 'review'" <<<"$missed" || ! grep -q "'pin': True" <<<"$missed"; then
  echo "renode-firmware: with no tap landing, the soak did not say the screen is a review with the PIN valid" >&2
  echo "$missed" >&2
  exit 1
fi
echo "renode-firmware: with no tap landing, the soak says the screen is a review with the PIN valid"
