#!/usr/bin/env bash
# The gate's checks, tested on what they must refuse. The checks live in
# gate-checks.sh; the gate calls them between its builds, and this file
# proves their negative behaviour with fixture objects, so that a check
# that has stopped catching anything fails here before it fails nowhere.
#
# The fixtures are compiled with the host C compiler: the checks read the
# symbol table of any ELF, which is why they work on images linked with
# rust-lld on runners that have no arm-none-eabi binutils.
set -euo pipefail
cd "$(dirname "$0")/.."

# shellcheck source=scripts/gate-checks.sh
source scripts/gate-checks.sh

if [ -z "$gate_elf_symbols" ]; then
  echo "test-gate-checks: readelf is missing; the checks were not tested" >&2
  exit 1
fi
if ! command -v cc > /dev/null 2>&1; then
  echo "test-gate-checks: no C compiler; the checks were not tested" >&2
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cat > "$work/with_curve.c" <<'EOF'
/* Symbols named as curve crates name theirs, in sections an image loads. */
int p256_verify(void) { return 1; }
const unsigned long ecdsa_table[4] = {1, 2, 3, 4};
EOF
cat > "$work/without_curve.c" <<'EOF'
/* Symbols no curve crate is named for. */
int plain_helper(void) { return 1; }
const unsigned long plain_table[4] = {1, 2, 3, 4};
EOF
cc -c -o "$work/with_curve.o" "$work/with_curve.c"
cc -c -o "$work/without_curve.o" "$work/without_curve.c"

pass() { printf 'test-gate-checks: %s\n' "$1"; }
fail() { printf 'test-gate-checks: %s\n' "$1" >&2; exit 1; }

# A check passes when its subject is as it should be...
gate_must_carry_curve "$work/with_curve.o" "fixture with curve symbols" \
  || fail "must-carry did not accept an object with curve symbols"
gate_must_not_carry_curve "$work/without_curve.o" "fixture without curve symbols" \
  || fail "must-not-carry did not accept an object without curve symbols"
gate_refuse_test_features "signer-firmware v0.1.0
├── default feature" \
  || fail "refuse-test-features did not accept a listing with no test feature"
pass "the checks accept what they should"

# ...and fails when it is not, which is the half that had no test.
if gate_must_carry_curve "$work/without_curve.o" "fixture without curve symbols"; then
  fail "must-carry accepted an object with no curve symbols: the no-PIN check would pass on an image that can sign"
fi
if gate_must_not_carry_curve "$work/with_curve.o" "fixture with curve symbols"; then
  fail "must-not-carry accepted an object with curve symbols: the no-PIN image would pass with a card in it"
fi
if gate_refuse_test_features "signer-firmware v0.1.0
├── test-touch feature"; then
  fail "refuse-test-features accepted a listing with test-touch: a board image could carry the touch seam"
fi
if gate_refuse_test_features "signer-firmware v0.1.0
├── trusted-card feature
│   └── test-auto-approve feature"; then
  fail "refuse-test-features accepted a nested test-auto-approve: a board image could approve itself"
fi
pass "the checks refuse what they should"

# The counting itself: named function and data symbols are counted, and a
# FILE marker for a compiled-and-dropped crate is not (the Ndx of such a
# symbol is ABS, not a section).
[ "$(gate_curve_code "$work/with_curve.o")" -ge 2 ] \
  || fail "curve symbols were not counted"
[ "$(gate_curve_code "$work/without_curve.o")" -eq 0 ] \
  || fail "plain symbols were counted"
pass "the count sees function and data symbols, and only those"
