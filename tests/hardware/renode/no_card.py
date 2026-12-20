#!/usr/bin/env python3
"""Check, under Renode, the image built without a PIN.

Such a device has no card to offer. It must say so, stay up, and keep
saying so: a console is opened after the device has booted, so it has to
learn the reason by asking. This is the only place that part of the
firmware runs, as it belongs to the board.

    python3 tests/hardware/renode/no_card.py <image built without SIGNER_PIN>

What it proves is the firmware's own logic on an emulated chip (see
`console.py` for what that is worth); nothing about a board.
"""

import importlib.util
import json
import os
import socket
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("console", os.path.join(HERE, "console.py"))
console = importlib.util.module_from_spec(spec)
spec.loader.exec_module(console)
console.TRACE = False


def main():
    image = sys.argv[1]
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    renode = console.Renode(image, port)
    device = console.Device(renode.transport, tail=renode.tail)
    results = []

    def check(name, ok):
        results.append((name, bool(ok)))
        print(f"[{'ok' if ok else 'FAIL'}] {name}", flush=True)

    def fatal_lines(said):
        return [line for line in said if line.startswith('{"event":"fatal"')]

    try:
        boot = json.loads(device.line())
        check("says at boot that it has no PIN", boot.get("event") == "boot" and boot.get("pin") is False)
        if boot.get("pin") is not False:
            # Not the image this check is for: there is no fatal line to wait for.
            raise console.Ended(f"the image was built with a PIN, or is not the firmware: {boot}")
        fatal = json.loads(device.line())
        check("says why it has no card", fatal.get("event") == "fatal" and bool(fatal.get("why")))
        why = fatal.get("why")

        def says_why(lines):
            return all(json.loads(line) == {"event": "fatal", "why": why} for line in lines)

        # As a console opened after the boot asks.
        said = device.settle("B", quiet=0.8)
        check("says why again when asked", len(said) == 1 and says_why(said))

        # Anything else, once per line, and never a reply to an instruction.
        said = device.settle("A 00A4040005F054545001", quiet=0.8)
        check(
            "answers an instruction with the reason and no reply",
            len(said) == 1 and says_why(said) and not any(line.startswith("R ") for line in said),
        )
        # Three lines in one write (`settle` ends its request with one).
        said = device.settle("a\nb\n", quiet=0.8)
        check("says it once per line sent", len(said) == 3 and says_why(said))
    except console.Ended as error:
        print(f"ENDED: {error.args[0]}", file=sys.stderr)
        results.append(("the check ran to the end", False))
    finally:
        renode.close()

    passed = all(ok for _, ok in results)
    print(
        json.dumps(
            {
                "all_passed": passed,
                "checks": len(results),
                "failed": [name for name, ok in results if not ok],
            }
        )
    )
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
