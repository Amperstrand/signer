#!/usr/bin/env python3
"""Count the Rust tests the gate runs, and hold the page that states the number to it.

`docs/verification.md` ends its table of suites with "Total: N Rust tests". The
number was kept by hand, and moved by hand with every test added, which is the
kind of number that drifts. This reads it from the build instead: cargo tells
which test executables it made for each package (and whether a target has the
standard test harness: the stories' runner has not, and is not a Rust test
count), each executable tells its test names, and a test that runs in more
than one build is counted once. The builds are those of the gate:

    cargo test --workspace --locked
    cargo test --locked -p trusted-satochip --features mock
    cargo test --locked -p signer-firmware --features test-touch

    scripts/test-count.py                 # the count and the page's, and 1 if they differ
    scripts/test-count.py --by-suite      # the same, with every target's count
    scripts/test-count.py --page FILE     # hold another page's "Total" line to the build
"""

import argparse
import json
import os
import subprocess
import sys
import tomllib

BUILDS = [
    ["--workspace"],
    ["-p", "trusted-satochip", "--features", "mock"],
    ["-p", "signer-firmware", "--features", "test-touch"],
]
PAGE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs", "verification.md")


def own_runners(manifest):
    """The test targets of a package that bring their own runner (`harness =
    false`): the stories' does, and what it runs is counted in scenarios, not
    as tests. Cargo's message does not say which targets those are."""
    with open(manifest, "rb") as file:
        targets = tomllib.load(file).get("test", [])
    return {target["name"] for target in targets if target.get("harness") is False}


def test_executables(selection):
    """The test executables of one selection of packages: (package, target, path)."""
    built = subprocess.run(
        ["cargo", "test", "--locked", "--no-run", "--message-format=json", *selection],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    found = []
    for line in built.splitlines():
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if message.get("reason") != "compiler-artifact" or not message.get("executable"):
            continue
        target = message["target"]
        # Not every executable cargo built here is a test: the binaries are
        # built too, for the tests that use them. The profile says which.
        if not message.get("profile", {}).get("test", False):
            continue
        if target["name"] in own_runners(message["manifest_path"]):
            continue
        package = package_name(message["package_id"])
        found.append((package, target["name"], message["executable"]))
    return found


def package_name(package_id):
    """The name in a cargo package id, in either of its two shapes:
    `path+file:///.../crates/trusted-ca#0.1.0`, or `registry+...#name@1.0.0`."""
    where, _, version = package_id.partition("#")
    if "@" in version:
        return version.split("@")[0]
    return where.rstrip("/").rsplit("/", 1)[-1]


def names(executable):
    listed = subprocess.run([executable, "--list"], capture_output=True, text=True, check=True)
    return {line[: -len(": test")] for line in listed.stdout.splitlines() if line.endswith(": test")}


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--by-suite", action="store_true", help="also print every target's count")
    parser.add_argument(
        "--page",
        default=PAGE,
        help="the page whose 'Total: N Rust tests' line is held to the build "
        "(default: docs/verification.md)",
    )
    args = parser.parse_args()
    by_suite = args.by_suite
    tests = {}
    for selection in BUILDS:
        for package, target, executable in test_executables(selection):
            tests.setdefault((package, target), set()).update(names(executable))
    counted = sum(len(each) for each in tests.values())

    stated = None
    with open(args.page, encoding="utf-8") as page:
        for line in page:
            if line.startswith("Total: "):
                stated = int(line.split()[1])
                break
    if by_suite:
        for (package, target), each in sorted(tests.items()):
            print(f"{len(each):4d}  {package} {target}")
    print(f"Rust tests the gate runs: {counted}; {os.path.relpath(args.page)} states: {stated}")
    if stated != counted:
        print("test-count: the page's total is not the number the gate runs", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
