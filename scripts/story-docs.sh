#!/usr/bin/env bash
# Run the user stories and refresh the walkthrough pages in docs/stories/.
#
# Each page is rendered from a passing run, so it shows real commands and
# real output with per-run values (keys, ports, times) replaced by
# placeholders. CI reruns this and fails if the pages change: the
# documentation then cannot drift from what the software does.
# With --check, fail when the committed pages differ from a fresh run.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="$PWD/target"
check=0
images=0
for arg in "$@"; do
  case "$arg" in
    --check) check=1 ;;
    # Also capture the simulator's display into docs/stories/images/.
    --images) images=1 ;;
    *) echo "usage: $0 [--check] [--images]" >&2; exit 2 ;;
  esac
done

cargo build --locked -p trusted-sim -p signer-cli -p trusted-pkcs11
# A scenario whose tools are missing is left out rather than failed, so say
# what is installed.
for tool in pkcs11-tool openssl nak; do
  command -v "$tool" > /dev/null 2>&1 || echo "story-docs: $tool is not installed; its scenarios are left out"
done

if [ "$images" = 1 ]; then
  # Pictures hold per-run values (key fingerprints, times), so they illustrate
  # the pages and are left out of the comparison below.
  export STORY_IMAGES="$PWD/docs/stories/images"
fi
STORY_DOCS="$PWD/docs/stories" cargo test --locked -p signer-stories --test stories

if [ "$check" = 1 ]; then
  if ! git diff --quiet -- docs/stories; then
    echo "story-docs: docs/stories is out of date; run scripts/story-docs.sh and commit the result" >&2
    git --no-pager diff --stat -- docs/stories >&2
    # What differs, so that it can be read in a CI log.
    git --no-pager diff -- docs/stories >&2
    exit 1
  fi
  echo "story-docs: the walkthrough pages match a fresh run"
fi
