#!/usr/bin/env python3
"""Run the board's way of using the session without a board.

`console.py` can drive the firmware over a serial port with a person at the
panel. Neither can be had here, so this checks that path with what can: a
pseudo-terminal pair, one end bridged to Renode's console socket, and a
finger that is asked for the way a person is ("tap APPROVE, then press
Enter") and answers from a pipe before it taps through the console. What it
proves is only that the serial transport, the prompts and the skipped
checks work; nothing about a board, and nothing about a person.

    SIGNER_PIN=<pin> python3 tests/hardware/renode/selftest_serial.py <image>
"""

import importlib.util
import json
import os
import pty
import socket
import subprocess
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("console", os.path.join(HERE, "console.py"))
console = importlib.util.module_from_spec(spec)
spec.loader.exec_module(console)


def main():
    image = sys.argv[1]
    pin = os.environ.get("SIGNER_PIN", "")
    if len(pin) < 4:
        raise SystemExit("set SIGNER_PIN to the PIN the image was built with")

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    renode = console.Renode(image, port)
    main_fd, board_fd = pty.openpty()
    stop = threading.Event()

    def bridge():
        sock = renode.transport.sock
        sock.settimeout(0.1)
        while not stop.is_set():
            try:
                data = sock.recv(4096)
                if not data:
                    return
                os.write(main_fd, data)
            except socket.timeout:
                pass
            except OSError:
                return

    def board_to_renode():
        while not stop.is_set():
            try:
                data = os.read(main_fd, 4096)
            except OSError:
                return
            if data:
                renode.transport.write(data)

    threads = [threading.Thread(target=bridge, daemon=True), threading.Thread(target=board_to_renode, daemon=True)]
    for thread in threads:
        thread.start()
    # The bridge needs a moment to exist before the image's boot line
    # reaches the port: the line is the first thing the session reads.
    renode.transport.write(b"\n")

    try:
        run = subprocess.run(
            [
                sys.executable,
                os.path.join(HERE, "console.py"),
                "--no-renode",
                "--port",
                os.ttyname(board_fd),
                "--touch",
                "prompted-console",
            ],
            env=dict(os.environ),
            # A press of Enter for every tap the session asks for.
            input="\n" * 12,
            capture_output=True,
            text=True,
            timeout=900,
        )
    finally:
        stop.set()
        renode.close()
        os.close(main_fd)
        os.close(board_fd)

    print(run.stdout[-3000:])
    summary = [line for line in run.stdout.splitlines() if line.startswith("{")]
    if run.returncode != 0:
        print(run.stderr[-2000:], file=sys.stderr)
        raise SystemExit(f"the session over the serial port ended with {run.returncode}")
    said = json.loads(summary[-1])
    expected_skipped = [
        "a touch shorter than a tick is not a tap; stray touches approve nothing",
        "a tap on NEXT turns the page",
    ]
    if said["skipped"] != expected_skipped:
        raise SystemExit(f"the session skipped {said['skipped']}, not {expected_skipped}")
    print("selftest-serial: the session ran over a serial port, with the taps asked for")


if __name__ == "__main__":
    main()
