#!/usr/bin/env python3
"""Drive the signer firmware under Renode, through its console.

This is the virtualized firmware lane: the image the board would run, on an
emulated Cortex-M4, with the chip's clock controller, random generator,
timer and UART modelled, and nothing else. The display, the SDRAM and the
touch controller are not modelled, so the image is built without the panel
and with `test-touch`: the test feeds touch samples over the console, into
the same tap recognition the touch controller feeds on a board.

What it proves: that the firmware boots, makes a key from the random
generator, answers the card protocol through its console, shows on its
display signal what it should, approves only on a tap that is a tap, and
signs with the key it published. What it does not prove: anything about the
panel, the touch hardware, the real random generator, or the board.

    SIGNER_PIN=246810 cargo build --release -p signer-firmware \\
        --target thumbv7em-none-eabihf --no-default-features --features test-touch
    python3 tests/hardware/renode/console.py \\
        target/thumbv7em-none-eabihf/release/signer-firmware
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time

APPROVE = (350, 740)
# Set it to see every line of the console.
TRACE = bool(os.environ.get("SIGNER_CONSOLE_TRACE"))
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..")


class Device:
    """The firmware's console, as a socket Renode serves."""

    def __init__(self, image, port):
        self.resc = tempfile.NamedTemporaryFile("w", suffix=".resc", delete=False)
        self.resc.write(
            "\n".join(
                [
                    "using sysbus",
                    "mach create",
                    f"machine LoadPlatformDescription @{os.path.join(ROOT, 'tests/hardware/renode/stm32f469i-disco.repl')}",
                    f"sysbus LoadELF @{os.path.abspath(image)}",
                    f'emulation CreateServerSocketTerminal {port} "console" false',
                    "connector Connect sysbus.usart3 console",
                    "start",
                    "",
                ]
            )
        )
        self.resc.close()
        self.log = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
        # Renode's monitor reads commands from its standard input, and quits
        # when it ends: it is a pipe that stays open until the test is done.
        self.renode = subprocess.Popen(
            ["renode", "--disable-gui", "--console", "-p", self.resc.name],
            stdin=subprocess.PIPE,
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 60
        while True:
            try:
                self.sock = socket.create_connection(("127.0.0.1", port), timeout=1)
                break
            except OSError:
                if time.time() > deadline or self.renode.poll() is not None:
                    raise SystemExit(f"Renode did not serve the console: {self.read_log()}")
                time.sleep(0.2)
        self.sock.settimeout(180)
        self.buffer = b""
        self.events = []
        self.started = False

    def read_log(self):
        """The last of what Renode printed."""
        if self.renode.poll() is not None or not self.log.closed:
            self.log.flush()
        try:
            with open(self.log.name) as log:
                return log.read()[-3000:]
        except OSError:
            return ""

    def stop(self):
        self.renode.stdin.close()
        self.renode.terminate()
        try:
            self.renode.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.renode.kill()
        for path in (self.resc.name, self.log.name):
            os.unlink(path)

    def line(self, timeout=180):
        """One line of what the device said."""
        end = time.time() + timeout
        while b"\n" not in self.buffer:
            self.sock.settimeout(max(0.01, end - time.time()))
            try:
                more = self.sock.recv(4096)
            except socket.timeout:
                if timeout <= 1:
                    raise TimeoutError
                raise SystemExit(f"the device said nothing for {timeout}s: {self.read_log()}")
            if not more:
                raise SystemExit(f"the console closed: {self.read_log()}")
            self.buffer += more
        line, _, self.buffer = self.buffer.partition(b"\n")
        text = line.decode(errors="replace").rstrip("\r")
        if TRACE:
            print(f"    << {text[:150]}")
        if not self.started:
            # The socket terminal opens with its telnet negotiation, glued
            # to the device's first line.
            text = text[text.find("{") :]
            self.started = True
        return text

    def reply(self, request):
        """Send an APDU and return the device's `R` line. The JSON lines it
        says before that are kept in `self.events`."""
        if TRACE:
            print(f">> {request[:60]}")
        self.sock.sendall(request.encode() + b"\n")
        while True:
            line = self.line()
            if line.startswith("R "):
                return line[2:]
            if line.startswith("E ") and not request.startswith("A"):
                raise SystemExit(f"{request!r} was refused: {line}")
            self.events.append(line)

    def settle(self, request, quiet=0.6):
        """Send a line that may answer nothing, and keep what the device says
        until it has been quiet for `quiet` seconds. An empty `request` is
        only a newline, which the device ignores: a way to wait."""
        if TRACE and request:
            print(f">> {request[:60]}")
        self.sock.sendall(request.encode() + b"\n")
        said = []
        end = time.time() + quiet
        while True:
            try:
                line = self.line(timeout=max(0.01, end - time.time()))
            except TimeoutError:
                return said
            if line.startswith("{"):
                self.events.append(line)
            said.append(line)
            end = time.time() + quiet

    def apdu(self, hex_request):
        """One APDU, as the console protocol has it: the host sends a line
        and waits for the device to finish answering before the next one.
        Returns (status word, data bytes)."""
        said = self.reply("A " + hex_request)
        # What follows the R line: audit records, and a screen that changed.
        self.settle("", quiet=0.25)
        word, _, data = said.partition(" ")
        return int(word, 16), bytes.fromhex(data) if data else b""

    def json_events(self):
        """The JSON lines said since the last call."""
        events, self.events = self.events, []
        return [json.loads(event) for event in events]

    def screen(self, screen):
        """The event of the display signal saying `screen`: among the lines
        already read, or still to come."""
        for index, event in enumerate(self.events):
            if event.startswith("{") and json.loads(event).get("screen") == screen:
                return json.loads(self.events.pop(index))
        while True:
            line = self.line()
            if line.startswith("{"):
                event = json.loads(line)
                if event.get("event") == "screen" and event.get("screen") == screen:
                    return event
            self.events.append(line)


def unhex(text):
    return bytes.fromhex(text)


def hexlify(data):
    return data.hex()


def tap(device, at, held):
    """Put a finger down at a point for `held` of the device's ticks (20 ms
    each), then lift it. What the device said while that happened."""
    x, y = at
    said = device.settle(f"T {x} {y}", quiet=0.05)
    time.sleep(held * 0.02)
    said += device.settle("T", quiet=0.3)
    return said


def main():
    image = sys.argv[1]
    pin = os.environ.get("SIGNER_PIN", "")
    if len(pin) < 4:
        raise SystemExit("set SIGNER_PIN to the PIN the image was built with")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    device = Device(image, port)
    device.events = []
    results = {}

    def check(name, ok):
        results[name] = bool(ok)
        print(f"[{'ok' if ok else 'FAIL'}] {name}")

    try:
        boot = json.loads(device.line())
        check("boots and reports", boot.get("event") == "boot")
        check("built with the PIN", boot.get("pin") is True)
        check("the heap answered", boot.get("heap") is True)

        word, _ = device.apdu("00A4040005F054545001")
        check("selects the applet", word == 0x9000)

        word, point = device.apdu("805B0100")
        check("publishes a P-256 key", word == 0x9000 and point[:1] == b"\x01" and len(point) == 66)
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
        from cryptography.hazmat.primitives import hashes

        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point[1:])

        word, _ = device.apdu("805002020400000020")
        check("refuses a request before the PIN", word == 0x6982)

        word, _ = device.apdu("8020000008" + pin.encode().hex().ljust(16, "f"))
        check("takes the PIN", word == 0x9000)
        check("logs the PIN", any(e.get("op") == "auth" for e in device.json_events()))

        digest = bytes(range(32))
        word, _ = device.apdu("805002020400000020")
        check("begins a digest request", word == 0x9000)
        word, _ = device.apdu("8051000020" + digest.hex())
        check("takes the digest", word == 0x9000)
        word, review = device.apdu("80520000")
        check("reviews it", word == 0x9000 and review[:1] == b"\x01")
        shown = device.screen("review")
        check("the display signal shows the review", shown.get("page") == 1)

        word, _ = device.apdu("80570000")
        check("no signature without approval", word == 0x6982)

        # Touches that are not a tap on approve.
        check("a single sample is not a tap", not any("screen" in s for s in tap(device, APPROVE, 1)))
        for at in [(0, 767), (479, 767), (239, 740), (350, 699), (0, 0)]:
            said = tap(device, at, 8)
            check(f"touches at {at} change nothing", not any("screen" in s for s in said))
        word, _ = device.apdu("80570000")
        check("stray touches approve nothing", word == 0x6982)

        # A tap: held for a few samples, then lifted.
        said = tap(device, APPROVE, 6)
        check(
            "a tap on approve approves",
            any('"screen":"approved"' in s for s in said),
        )

        word, _ = device.apdu("80570000")
        check("commits", word == 0x9000)
        word, length = device.apdu("80580000")
        check("has a result", word == 0x9000 and length == b"\x01\x00\x00\x00\x40")
        word, signature = device.apdu("80590000")
        check("the result is a raw r || s", word == 0x9000 and len(signature) == 64)
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        try:
            from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

            public.verify(
                encode_dss_signature(r, s), digest, ec.ECDSA(Prehashed(hashes.SHA256()))
            )
            check("the signature verifies under the published key", True)
        except Exception as error:  # noqa: BLE001
            check("the signature verifies under the published key", False)
            print(error)

        audit = [json.loads(line) for line in device.events if line.startswith("{")]
        device.events = []
        check("the device signed exactly once", sum(e.get("op") == "sign" for e in audit) == 1)
        check(
            "every audit record says the clock is no wall clock",
            all(e.get("ts_provenance") == "firmware-uptime-no-rtc" for e in audit if "op" in e),
        )

        word, _ = device.apdu("805C0000")
        check("deauthenticates on request", word == 0x9000)
        word, _ = device.apdu("805002020400000020")
        check("and the PIN is needed again", word == 0x6982)
    finally:
        device.stop()

    passed = all(results.values())
    print(json.dumps({"all_passed": passed, "checks": len(results)}))
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
