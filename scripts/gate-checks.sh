# The gate's checks, as functions the gate calls and tests exercise.
#
# Sourced by scripts/test.sh (which keeps the order and the builds around
# them) and by scripts/test-gate-checks.sh (which proves the checks fail
# when they should). A change here is a change to what judges the work:
# it is a commit of its own, and the tests say what it now catches.

# The symbol reader an image is inspected with. readelf or llvm-readelf:
# CI links with rust-lld and has no arm-none-eabi binutils.
gate_elf_symbols=
for tool in readelf llvm-readelf; do
  if command -v "$tool" > /dev/null 2>&1; then gate_elf_symbols=$tool; break; fi
done

# The curve arithmetic an image carries: its function and data symbols, in
# sections the image loads, that are named for a curve crate. A debug build
# leaves `FILE` markers for crates it compiled and dropped; those are not
# code, and are not counted.
gate_curve_code() {
  "$gate_elf_symbols" -sW "$1" \
    | awk '$4 ~ /^(FUNC|OBJECT)$/ && $7 ~ /^[0-9]+$/ { print $8 }' \
    | grep -cE 'p256|ecdsa|primeorder|crypto_bigint|elliptic_curve|secp256k1|kp256' || true
}

# The image built with a PIN carries the curve code: this is what makes the
# absence in the image built without one mean something.
gate_must_carry_curve() {
  if [ "$(gate_curve_code "$1")" -eq 0 ]; then
    echo "test.sh: the $2 carries no curve code; the check below would prove nothing" >&2
    return 1
  fi
}

# The image built without a PIN carries no curve code: there is nothing in
# it that could sign, however the device is asked.
gate_must_not_carry_curve() {
  if [ "$(gate_curve_code "$1")" -ne 0 ]; then
    echo "test.sh: the $2 carries curve code" >&2
    return 1
  fi
}

# Automatic approval and touch samples over the console are features for
# tests only. Neither may reach an image for a board: a host could approve,
# or tap. The input is the `cargo tree -e features` listing of the image.
gate_refuse_test_features() {
  if printf '%s\n' "$1" | grep -qE "test-(auto-approve|touch)"; then
    echo "test.sh: the firmware image is built with a test feature" >&2
    return 1
  fi
}

# The tools the user stories run that a host may not have: those their tags
# name (the table is in crates/signer-stories/src/world.rs) and nak, whose
# step is skipped with a note that the Nostr page records. The walkthrough
# pages can be rendered whole, and so compared, only where all of them are
# installed. Prints the ones that are missing, one per line.
gate_missing_story_tools() {
  local tool dir provider=
  for tool in pkcs11-tool nak; do
    command -v "$tool" > /dev/null 2>&1 || echo "$tool"
  done
  for dir in \
    "$(openssl version -modulesdir 2> /dev/null || true)" \
    "$(openssl version -d 2> /dev/null | sed -n 's/^OPENSSLDIR: "\(.*\)"$/\1/p')/ossl-modules" \
    "/usr/lib/$(uname -m)-linux-gnu/ossl-modules" \
    /usr/lib64/ossl-modules /usr/lib/ossl-modules
  do
    if [ -n "$dir" ] && [ -e "$dir/pkcs11.so" ]; then
      provider=$dir/pkcs11.so
      break
    fi
  done
  [ -n "$provider" ] || echo "OpenSSL's pkcs11-provider"
  python3 -c 'import cryptography' 2> /dev/null || echo "Python cryptography"
}
