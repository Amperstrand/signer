#!/usr/bin/env bash
# Read-only labgrid status. Does not acquire, flash, power-cycle, or open a
# console. Use this before asking for a hardware window.
set -euo pipefail

labgrid-client who
for place in stm32-ccid f469-specter-film stm32-f746 vcard-satochip vcard-javacard; do
  echo
  echo "=== $place ==="
  labgrid-client -p "$place" show || true
done
