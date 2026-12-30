#!/usr/bin/env python3
"""Drive the signer firmware through its console: under Renode, or on a board.

One session, and two places to run it.

Under Renode (the default), this is the virtualized firmware lane: the image
the board would run, on an emulated Cortex-M4, with the chip's clock
controller, random generator, timer and UART modelled, and nothing else.
The display, the SDRAM and the touch controller are not modelled, so the
image is built without the panel and with `test-touch`: the test feeds touch
samples over the console, into the same tap recognition the touch controller
feeds on a board.

    ./scripts/renode-firmware.sh

On a board, the same session runs over the ST-LINK virtual COM port, with the
image that has the panel, and the taps are made with a finger:

    SIGNER_PIN=<the PIN the image was built with> python3 \\
        tests/hardware/renode/console.py --port /dev/serial/by-id/<ST-Link> \\
        --no-renode target/thumbv7em-none-eabihf/release/signer-firmware

What the session proves, wherever it runs: that the firmware boots, makes a
key from the random generator, answers the card protocol through its
console, shows on its display signal what it should, approves only on a tap
that is a tap, and signs with the key it published: a digest, a certificate
for a request, and a firmware manifest. Under Renode it proves nothing about
the panel, the touch hardware, the real random generator, or the board; on a
board it proves what the checks say and no more (a passed check that needed
a finger says a finger tapped; it does not say what the panel showed).

A board with nobody at it is `--touch none`: every check that needs a finger
is skipped by name ("no finger at the board"), and the session ends cleanly
after the ones that need none. That is the mode for an unattended window;
the Renode lane runs it once too, so the mode itself is proved.

The audit records the device says over its console are kept, in the order
it said them, and checked as a host collecting them would check them: each
record says the tag of the record before it, and they must form one chain
from the first. The check is written here from the documentation alone, with
Python's `hashlib` and `json`, so it is a second implementation of the chain
and not the device's own. The session also shows what the chain cannot see:
a record changed on its way is found, and a log cut short at its end is not.
The first record is the key's: it says which generator the key was made
from, how many times that generator was reset, and that every word differed
from the one before it. The firmware reads the generator through those
checks; under Renode the generator is a model, so the record says what the
checks did with the model's words, no more.

The console takes one line at a time: each request waits for the device to
finish its answer (the firmware's README says why).
"""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

APPROVE = (350, 740)
NEXT = (412, 648)
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..")
# Why a check that needs a finger was skipped: `--touch none`.
NO_FINGER = "no finger at the board (--touch none)"
# Set it to see every line of the console.
TRACE = bool(os.environ.get("SIGNER_CONSOLE_TRACE"))


class Ended(Exception):
    """The session cannot go on; `args[0]` says why."""


def audit_chain_breaks(lines):
    """Where a device audit log stops being one chain.

    Each record is one line, as the device wrote it, ending in `prev_tag`:
    the tag of the record before it. A record's own tag is
    `SHA-256(tag before it || its whole line)`, and the first record's is
    thirty-two zero bytes. Returns `(at, head)`: `at` the index of the first
    line that is not a record or does not follow from the one before it
    (`None` when every line does), and `head` the tag of the last line that
    did: what an auditor keeps, since a log cut short at its end is one that
    verifies, to another head.
    """
    tag = bytes(32)
    for index, line in enumerate(lines):
        try:
            said = bytes.fromhex(json.loads(line)["prev_tag"])
        except (ValueError, KeyError, TypeError):
            return index, tag
        if said != tag:
            return index, tag
        tag = hashlib.sha256(tag + line.encode()).digest()
    return None, tag


class Transport:
    """Bytes both ways. `read` returns what arrived until `timeout` passes."""

    def read(self, timeout):
        raise NotImplementedError

    def write(self, data):
        raise NotImplementedError

    def close(self):
        pass


class Socket(Transport):
    def __init__(self, port):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)

    def read(self, timeout):
        self.sock.settimeout(max(0.01, timeout))
        try:
            return self.sock.recv(4096)
        except socket.timeout:
            return b""

    def write(self, data):
        self.sock.sendall(data)

    def close(self):
        self.sock.close()


class Serial(Transport):
    """A serial port in raw mode, with the standard library alone."""

    def __init__(self, port, baud):
        import fcntl
        import termios

        rates = {
            115200: termios.B115200,
            230400: termios.B230400,
            57600: termios.B57600,
        }
        if baud not in rates:
            raise Ended(f"baud rate {baud} is not one of {sorted(rates)}")
        self.fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        attrs = termios.tcgetattr(self.fd)
        iflag, oflag, cflag, lflag, ispeed, ospeed, cc = attrs
        iflag &= ~(
            termios.IGNBRK | termios.BRKINT | termios.PARMRK | termios.ISTRIP
            | termios.INLCR | termios.IGNCR | termios.ICRNL | termios.IXON
        )
        oflag &= ~termios.OPOST
        lflag &= ~(termios.ECHO | termios.ECHONL | termios.ICANON | termios.ISIG | termios.IEXTEN)
        cflag &= ~(termios.CSIZE | termios.PARENB)
        cflag |= termios.CS8 | termios.CREAD | termios.CLOCAL
        # Wake up after a tenth of a second with whatever arrived.
        cc[termios.VMIN] = 0
        cc[termios.VTIME] = 1
        termios.tcsetattr(
            self.fd, termios.TCSANOW, [iflag, oflag, cflag, lflag, rates[baud], rates[baud], cc]
        )
        fcntl.fcntl(self.fd, fcntl.F_SETFL, os.O_NONBLOCK)

    def read(self, timeout):
        end = time.time() + timeout
        data = b""
        while True:
            try:
                data += os.read(self.fd, 4096)
                end = time.time() + 0.02
            except BlockingIOError:
                pass
            if time.time() >= end:
                return data
            time.sleep(0.005)

    def write(self, data):
        while data:
            try:
                data = data[os.write(self.fd, data) :]
            except BlockingIOError:
                time.sleep(0.01)

    def close(self):
        os.close(self.fd)


class Renode:
    """Renode running the image, with the console on a socket."""

    def __init__(self, image, port):
        self.resc = tempfile.NamedTemporaryFile("w", suffix=".resc", delete=False)
        self.resc.write(
            "\n".join(
                [
                    "using sysbus",
                    "mach create",
                    "machine LoadPlatformDescription @"
                    + os.path.join(ROOT, "tests/hardware/renode/stm32f469i-disco.repl"),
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
                self.transport = Socket(port)
                return
            except OSError:
                if time.time() > deadline or self.renode.poll() is not None:
                    raise Ended(f"Renode did not serve the console: {self.tail()}")
                time.sleep(0.2)

    def tail(self):
        """The last of what Renode printed."""
        try:
            self.log.flush()
            with open(self.log.name) as log:
                return log.read()[-3000:]
        except OSError:
            return ""

    def close(self):
        self.transport.close()
        self.renode.stdin.close()
        self.renode.terminate()
        try:
            self.renode.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.renode.kill()
        for path in (self.resc.name, self.log.name):
            os.unlink(path)


class Device:
    """The firmware's console, as lines."""

    def __init__(self, transport, tail=str, booted_before=False):
        self.transport = transport
        self.tail = tail
        self.buffer = b""
        self.events = []
        self.started = False
        # On a board the device booted before the port was opened, and its
        # boot line is gone: it is asked for instead (`B`).
        self.booted_before = booted_before
        # Every audit record the device said, in the order it said them.
        self.audit_lines = []

    def boot(self):
        """The line the device said as it came up. Under Renode it is still
        to come, the device booting after this console connects. On a board
        it was said before the port was opened, so it is asked for, and
        anything still waiting on the port from before is passed over."""
        if not self.booted_before:
            return self.line()
        # Asked up to three times: each answer is read until the device has
        # been quiet a moment, so a device that answers something else is
        # reported at once and not waited for. A line that names the boot
        # but does not parse lost a byte on the way (seen once on a board,
        # 2026-12-20): it is asked for again, not parsed.
        last = None
        for _ in range(3):
            said = self.settle("B", quiet=1.0)
            for line in said:
                if line.startswith("{") and ('"event":"boot"' in line or '"event":"fatal"' in line):
                    self.events.remove(line)
                    try:
                        json.loads(line)
                    except json.JSONDecodeError:
                        last = line
                        break
                    return line
        if last is not None:
            raise Ended(f"asked for its boot line three times, and each answer lost a byte: {last[:120]}")
        raise Ended(f"asked for its boot line, and the device said: {said[:4]}")

    def line(self, timeout=180):
        """One line of what the device said."""
        end = time.time() + timeout
        while b"\n" not in self.buffer:
            more = self.transport.read(max(0.01, end - time.time()))
            end_of_wait = time.time() >= end
            if not more:
                if end_of_wait:
                    if timeout <= 1:
                        raise TimeoutError
                    raise Ended(f"the device said nothing for {timeout}s: {self.tail()}")
                continue
            self.buffer += more
        line, _, self.buffer = self.buffer.partition(b"\n")
        text = line.decode(errors="replace").rstrip("\r")
        if not self.started:
            # A socket terminal opens with its telnet negotiation, glued to
            # the device's first line.
            text = text[text.find("{") :]
            self.started = True
        if TRACE:
            print(f"    << {text[:150]}")
        if text.startswith('{"seq":'):
            self.audit_lines.append(text)
        return text

    def settle(self, request, quiet=0.6):
        """Send a line that may answer nothing, and keep what the device says
        until it has been quiet for `quiet` seconds. An empty `request` is
        only a newline, which the device ignores: a way to wait."""
        if TRACE and request:
            print(f">> {request[:60]}")
        self.transport.write(request.encode() + b"\n")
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

    def reply(self, request):
        """Send an APDU and return the device's `R` line. The JSON lines it
        says before that are kept in `self.events`."""
        if TRACE:
            print(f">> {request[:60]}")
        self.transport.write(request.encode() + b"\n")
        while True:
            line = self.line()
            if line.startswith("R "):
                return line[2:]
            if line.startswith("E ") and not request.startswith("A"):
                raise Ended(f"{request!r} was refused: {line}")
            if line.startswith("{"):
                self.events.append(line)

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

    def submit(self, app, mech, payload):
        """`TT_BEGIN`, the payload in `TT_CHUNK`s, and every page of
        `TT_REVIEW`. Returns the review pages."""
        word, _ = self.apdu(f"8050{app:02x}{mech:02x}04" + len(payload).to_bytes(4, "big").hex())
        if word != 0x9000:
            return word, b""
        for at in range(0, len(payload), 255):
            chunk = payload[at : at + 255]
            word, _ = self.apdu(f"80510000{len(chunk):02x}" + chunk.hex())
            if word != 0x9000:
                return word, b""
        word, page = self.apdu("80520000")
        if word != 0x9000:
            return word, b""
        pages = page[:1]
        review = page
        for index in range(1, page[0]):
            word, page = self.apdu(f"8052{index:02x}00")
            if word != 0x9000:
                return word, b""
            review += page[33:]
        return word, review

    def result(self):
        """`TT_RESULT_LEN`, then the result in `TT_RESULT_CHUNK`s."""
        word, said = self.apdu("80580000")
        if word != 0x9000:
            return word, b""
        length = int.from_bytes(said[1:5], "big")
        out = b""
        while len(out) < length:
            word, chunk = self.apdu(f"8059{len(out) >> 8:02x}{len(out) & 0xff:02x}")
            if word != 0x9000 or not chunk:
                break
            out += chunk
        return word, out


class Finger:
    """How a tap is made. `ticks` are the device's ticks a finger is held.

    A tap is `press` (the finger goes down and stays `ticks` or more), then
    `lift`. A finger can also be left down across what the host does: `rest`
    puts it down, `held_for` lets ticks pass, and `lift` lifts it.
    """

    def press(self, device, at, ticks, what):
        raise NotImplementedError

    def lift(self, device):
        raise NotImplementedError

    def rest(self, device, at, what):
        raise NotImplementedError

    def held_for(self, device, ticks):
        raise NotImplementedError

    def able_to_miss(self):
        """Whether this finger can make the touches that must not count."""
        return True

    # Whether nobody is at the board at all (NoFinger): the checks that
    # need a finger are then skipped by name instead of being made.
    absent = False


class NoFinger(Finger):
    """Nobody is at the board. Every check that needs a finger is skipped
    by name, and the session ends cleanly after the ones that need none:
    what a board answers without a hand — the boot, the touch controller,
    the reviews, the refusals — is most of what the emulator cannot."""

    absent = True

    def able_to_miss(self):
        return False

    def press(self, device, at, ticks, what):
        return []

    def rest(self, device, at, what):
        # No finger comes down, and nothing is asked of anyone.
        return []

    def held_for(self, device, ticks):
        return []

    def lift(self, device):
        # Nothing lifts either; the device is left to say what it says.
        return device.settle("", quiet=0.5)


class ConsoleFinger(Finger):
    """The `test-touch` seam: the finger is put down over the console and
    the device reads it on its own tick, every 20 ms.

    The device's tick is not synchronised with anything here, so a finger
    cannot be held for an exact number of ticks from outside. It can be
    held for certainly enough of them (the wait is generous), or for none
    at all: `ticks` 0 puts the finger down and lifts it in one write, and
    the device never sees it down at a tick. The exact one- and two-tick
    cases are pinned on the host, in `signer_firmware::protocol`'s tests.
    """

    # The console I/O, with nothing said to anybody: the methods that
    # name themselves `_` are what a tap is made of, and the others may
    # add a prompt around them (as `PromptedConsoleFinger` does).

    def _down(self, device, at):
        x, y = at
        return device.settle(f"T {x} {y}", quiet=0.05)

    def _up(self, device):
        return device.settle("T", quiet=0.3)

    def rest(self, device, at, what):
        return self._down(device, at)

    def held_for(self, device, ticks):
        # Three times the ticks asked for, and more: enough of them pass.
        time.sleep(0.1 + ticks * 0.06)
        return []

    def press(self, device, at, ticks, what):
        if ticks == 0:
            # Down and up between two ticks.
            x, y = at
            device.transport.write(f"T {x} {y}\nT\n".encode())
            return []
        said = self._down(device, at)
        return said + self.held_for(device, ticks)

    def lift(self, device):
        return self._up(device)


class HumanFinger(Finger):
    """A person at the bench: told which button to tap, and waited for."""

    def __init__(self):
        self.what = "APPROVE"
        self.explained = False
        self.resting = False

    def press(self, device, at, ticks, what):
        self.what = what
        return []

    def rest(self, device, at, what):
        self.explain()
        self.what = what
        self.resting = True
        input(f"  ...rest a finger on {what} and keep it there; press Enter here while "
              "it stays down: ")
        return []

    def held_for(self, device, ticks):
        # How long a person holds a finger is theirs; the checks that ask
        # for a resting finger do not depend on it.
        return []

    def lift(self, device):
        self.explain()
        if self.resting:
            self.resting = False
            input("  ...lift your finger, then press Enter: ")
        else:
            input(f"  ...tap {self.what}, then press Enter: ")
        return device.settle("", quiet=1.0)

    def explain(self):
        if not self.explained:
            print(
                "\nThe checks that follow need taps on the panel. At the bottom are "
                "REJECT on the left (red)\nand APPROVE on the right (green); the page "
                "buttons are just above them. Each time, do what\nthe line says, "
                "then press Enter here.",
                flush=True,
            )
            self.explained = True

    def able_to_miss(self):
        # A person cannot be asked to tap "wrongly" in a controlled way.
        return False


class PromptedConsoleFinger(ConsoleFinger):
    """The console finger, but asked for the way a person is: it waits for
    an Enter, then taps. For `selftest_serial.py`, which has no person."""

    def __init__(self):
        super().__init__()
        self.what = "APPROVE"

    def __init__(self):
        super().__init__()
        self.what = "APPROVE"
        self.resting = False

    def press(self, device, at, ticks, what):
        # One prompt for the whole tap, as a person is asked once.
        self.what = what
        input(f"  ...tap {what}, then press Enter: ")
        return ConsoleFinger.press(self, device, at, ticks, what)

    def rest(self, device, at, what):
        self.what = what
        self.resting = True
        input(
            f"  ...rest a finger on {what} and keep it there; press Enter here while "
            "it stays down: "
        )
        return self._down(device, at)

    def lift(self, device):
        if self.resting:
            self.resting = False
            input("  ...lift your finger, then press Enter: ")
        return self._up(device)

    def able_to_miss(self):
        return False


class Session:
    """The checks, in order. Each is recorded with its own name."""

    def __init__(self, device, finger, pin):
        self.device = device
        self.finger = finger
        self.pin = pin
        # Every check: (name, True, False, or None when it was skipped).
        self.results = []

    def check(self, name, ok):
        self.results.append((name, bool(ok)))
        print(f"[{'ok' if ok else 'FAIL'}] {name}", flush=True)

    def skipped(self, name, why):
        self.results.append((name, None))
        print(f"[skip] {name}: {why}", flush=True)

    def tap(self, at, ticks, what):
        said = self.finger.press(self.device, at, ticks, what)
        return said + self.finger.lift(self.device)

    def approve(self, what):
        """Approve the request on the display. What the device said."""
        said = " ".join(self.tap(APPROVE, 6, "APPROVE"))
        self.check(f"a tap on approve approves {what}", '"screen":"approved"' in said)

    def commit_and_fetch(self, what):
        """Commit, then fetch the result."""
        word, _ = self.device.apdu("80570000")
        self.check(f"commits {what}", word == 0x9000)
        return self.device.result()

    def audit_of(self, what):
        audit = [json.loads(e) for e in self.device.events if e.startswith("{")]
        self.device.events = []
        self.check(
            f"the device signed {what} exactly once",
            sum(e.get("op") == "sign" for e in audit) == 1,
        )
        self.check(
            f"every audit record of {what} says the clock is no wall clock",
            all(e.get("ts_provenance") == "firmware-uptime-no-rtc" for e in audit if "op" in e),
        )

    def verify_raw(self, public, digest, signature):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import (
            Prehashed,
            encode_dss_signature,
        )

        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        public.verify(encode_dss_signature(r, s), digest, ec.ECDSA(Prehashed(hashes.SHA256())))

    def take_pin(self, name):
        """Verify the PIN. A device that refuses it has no review to show,
        so the session ends here, with the reason."""
        word, _ = self.device.apdu("8020000008" + self.pin.encode().hex().ljust(16, "f"))
        self.check(name, word == 0x9000)
        if word != 0x9000:
            raise Ended(
                f"the device refused the PIN with {word:04X}: SIGNER_PIN must be the PIN "
                "the image was built with"
            )

    def opens_login(self, name):
        """Select and verify the PIN again."""
        self.device.apdu("00A4040005F054545001")
        self.take_pin(f"the PIN is taken again for {name}")

    def run(self):
        device = self.device
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        def catches(name, attempt):
            """Record `attempt()` as check `name`, with its error printed."""
            try:
                attempt()
                self.check(name, True)
            except Exception as error:  # noqa: BLE001
                print(error)
                self.check(name, False)

        # What the image says of itself decides what may be asked of it.
        said_at_boot = device.boot()
        boot = json.loads(said_at_boot)
        if boot.get("event") == "fatal":
            # The device stays up and says why it has no card to offer.
            self.skipped("the session", f"the device reports: {boot}")
            return
        self.check("boots and reports", boot.get("event") == "boot")
        if boot.get("pin") is False:
            # The device says why it has no card to offer, and stays up.
            self.check("built with the PIN", False)
            fatal = json.loads(device.line())
            self.skipped("the session", f"the device reports: {fatal}")
            return
        self.check("built with the PIN", boot.get("pin") is True)
        self.check("the heap answered", boot.get("heap") is True)
        if boot.get("panel"):
            # Reaching its boot line at all means the SDRAM behind the
            # display passed its test: otherwise the device reports a fatal
            # event and offers no card.
            self.check("the touch controller answered", boot.get("touch") is True)
        else:
            self.check("built without the panel", boot.get("panel") is False)
        # A console opened after the boot asks (`B`) and gets the same line.
        self.check("says its boot line again when asked", said_at_boot in device.settle("B", quiet=0.3))

        word, _ = device.apdu("00A4040005F054545001")
        self.check("selects the applet", word == 0x9000)

        word, point = device.apdu("805B0100")
        self.check(
            "publishes a P-256 key",
            word == 0x9000 and point[:1] == b"\x01" and len(point) == 66,
        )
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point[1:])

        word, _ = device.apdu("805002020400000020")
        self.check("refuses a request before the PIN", word == 0x6982)

        self.take_pin("takes the PIN")
        self.check("logs the PIN", any(e.get("op") == "auth" for e in device.json_events()))

        # ---- a digest
        def lifts_approving_nothing(name):
            """Lift the finger: the screen must not change, and the request
            must still be waiting for an approval. With no finger down
            there is nothing to test, and the check is skipped."""
            if self.finger.absent:
                self.skipped(name, NO_FINGER)
                return
            said = " ".join(self.finger.lift(device))
            word, _ = device.apdu("80570000")
            self.check(name, '"screen"' not in said and word == 0x6982)

        # A finger resting where approve will be before the request arrives
        # is no tap on the review that appears under it.
        self.finger.rest(device, APPROVE, "APPROVE")
        word, review = device.submit(0x02, 0x02, bytes(range(32)))
        self.check("reviews a digest request", word == 0x9000 and review[:1] == b"\x01")
        self.check(
            "the display signal shows the review",
            device.screen("review").get("page") == 1,
        )
        self.finger.held_for(device, 10)
        lifts_approving_nothing("a finger at rest before the review appeared approves nothing")

        # A finger on approve, and the host replaces the request under it:
        # its lifting approves the replacement not. What is signed from here
        # is the replacement.
        self.finger.rest(device, APPROVE, "APPROVE")
        self.finger.held_for(device, 6)
        digest = bytes(range(1, 33))
        word, review = device.submit(0x02, 0x02, digest)
        self.check(
            "the host replaces the request under the finger",
            word == 0x9000 and review[:1] == b"\x01",
        )
        self.finger.held_for(device, 10)
        lifts_approving_nothing("a request replaced under a finger is not approved by its release")

        word, _ = device.apdu("80570000")
        self.check("no signature without approval", word == 0x6982)

        if self.finger.able_to_miss():

            def changes_nothing(name, said):
                self.check(name, not any('"screen"' in s for s in said))

            changes_nothing("a touch shorter than a tick is not a tap", self.tap(APPROVE, 0, "APPROVE"))

            for at in [(0, 767), (479, 767), (239, 740), (350, 699), (0, 0)]:
                changes_nothing(
                    f"touches at {at} change nothing", self.tap(at, 8, "nowhere in particular")
                )
            word, _ = device.apdu("80570000")
            self.check("stray touches approve nothing", word == 0x6982)
        else:
            self.skipped(
                "a touch shorter than a tick is not a tap; stray touches approve nothing",
                "they need touches nobody can be asked to make in a controlled way",
            )

        def signs(what, approved_name, attempt, names):
            """The checks from the approval on: a finger's tap, the commit,
            the signature and its audit record. They need a finger; with
            nobody at the board each is skipped by name, and the host ends
            the request the way a host may — it says no — so the next one
            gets its own review."""
            if self.finger.absent:
                self.skipped(approved_name, NO_FINGER)
                for name in names:
                    self.skipped(name, NO_FINGER)
                word, _ = device.apdu("80550000")
                self.check(f"the host rejects {what}", word == 0x9000)
                word, _ = device.apdu("80570000")
                self.check(f"a rejected request signs nothing ({what})", word == 0x6985)
                # What the device said since the request: no signature in it,
                # and the queue of its lines is drained for the next request,
                # as `audit_of` drains it after a signature.
                said = device.json_events()
                self.check(f"nothing was signed for {what}", not any(e.get("op") == "sign" for e in said))
                return
            self.approve(what)
            attempt()

        def the_digest():
            word, signature = self.commit_and_fetch("the digest")
            self.check("the result is a raw r || s", word == 0x9000 and len(signature) == 64)
            catches(
                "the signature verifies under the published key",
                lambda: self.verify_raw(public, digest, signature),
            )
            self.audit_of("the digest")

        signs(
            "the digest",
            "a tap on approve approves the digest",
            the_digest,
            [
                "commits the digest",
                "the result is a raw r || s",
                "the signature verifies under the published key",
                "the device signed the digest exactly once",
                "every audit record of the digest says the clock is no wall clock",
            ],
        )

        # ---- a certificate for a request
        with open(os.path.join(ROOT, "crates/trusted-ca/fixtures/csr_good.der"), "rb") as fixture:
            request = fixture.read()
        self.opens_login("the certificate request")
        word, review = device.submit(0x01, 0x01, request)
        self.check("reviews a certificate request", word == 0x9000 and review[:1] >= b"\x01")
        pages = device.screen("review").get("pages", 0)
        self.check("the display signal shows a review of more than one page", pages >= 2)
        if self.finger.able_to_miss():
            turned = '"screen":"review","page":2' in " ".join(self.tap(NEXT, 6, "NEXT"))
            self.check("a tap on NEXT turns the page", turned)
        else:
            self.skipped("a tap on NEXT turns the page", "one tap is asked per request")
        def the_certificate():
            word, certificate = self.commit_and_fetch("the certificate request")

            def issued():
                cert = x509.load_der_x509_certificate(certificate)
                public.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
                subject = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
                if subject != "router-001.lab.invalid":
                    raise ValueError(f"the subject is {subject!r}")

            catches("the device signed a certificate for router-001.lab.invalid", issued)
            self.audit_of("the certificate")

        signs(
            "the certificate request",
            "a tap on approve approves the certificate request",
            the_certificate,
            [
                "commits the certificate request",
                "the device signed a certificate for router-001.lab.invalid",
                "the device signed the certificate exactly once",
                "every audit record of the certificate says the clock is no wall clock",
            ],
        )

        # ---- a firmware manifest
        manifest = (
            b"SGNFW1"
            + (1).to_bytes(2, "big")
            + bytes([9]) + b"stm32f469"
            + bytes([10]) + b"2026.12.19"
            + (1024).to_bytes(8, "big")
            + bytes([0xCD]) * 32
            + (7).to_bytes(8, "big")
        )
        self.opens_login("the manifest")
        word, review = device.submit(0x16, 0x01, manifest)
        self.check("reviews a firmware manifest", word == 0x9000)
        def the_manifest():
            _, signature = self.commit_and_fetch("the manifest")
            catches(
                "the device signed the manifest",
                lambda: public.verify(signature, manifest, ec.ECDSA(hashes.SHA256())),
            )
            self.audit_of("the manifest")

        signs(
            "the manifest",
            "a tap on approve approves the manifest",
            the_manifest,
            [
                "commits the manifest",
                "the device signed the manifest",
                "the device signed the manifest exactly once",
                "every audit record of the manifest says the clock is no wall clock",
            ],
        )

        # ---- no Nostr key on the device
        word, _ = device.apdu("805B0200")
        self.check("has no Nostr key to publish", word == 0x6A86)

        # ---- leaving
        word, _ = device.apdu("805C0000")
        self.check("deauthenticates on request", word == 0x9000)
        word, _ = device.apdu("805002020400000020")
        self.check("and the PIN is needed again", word == 0x6982)

        # ---- the audit, as a host collecting the console's lines has it
        lines = device.audit_lines
        broken, head = audit_chain_breaks(lines)
        self.check("the audit records the device said form one chain", broken is None and bool(lines))
        # The first record is the key's, and says what the generator did
        # when the key was made. Under Renode the generator is a model that
        # sets no error flag, so no reset is expected; that the register
        # reads under the checks work on the chip is not shown here.
        keygen = [json.loads(line) for line in lines if '"op":"keygen"' in line]
        self.check(
            "the first audit record says the key was made from the chip's generator, "
            "reset 0 times, the test passed",
            len(keygen) == 1
            and lines[0].startswith('{"seq":1,"op":"keygen"')
            and keygen[0].get("key_id") == 1
            and keygen[0].get("rng_source") == "stm32f4-rng"
            and keygen[0].get("rng_resets") == 0
            and keygen[0].get("rng_test") == "passed"
            and keygen[0].get("prev_tag") == "0" * 64,
        )
        # The approval, changed on its way: found at the record after it.
        # With no finger there is none, and the second record stands in.
        at = next((i for i, line in enumerate(lines) if '"op":"approve"' in line), 1)
        changed = list(lines)
        start = changed[at].index('"decision":"') + len('"decision":"')
        end = changed[at].index('"', start)
        changed[at] = changed[at][:start] + "forged" + changed[at][end:]
        self.check(
            "a record changed on its way to the auditor is found",
            audit_chain_breaks(changed)[0] == at + 1,
        )
        # The last record cut off: not found. The head is another one, and
        # a head tag kept when the log was whole is what tells.
        short_at, short_head = audit_chain_breaks(lines[:-1])
        self.check(
            "a log cut short at its end is not found: its head tag is what tells",
            short_at is None and short_head != head,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("image", nargs="?", help="the firmware image for Renode")
    parser.add_argument("--no-renode", action="store_true", help="the firmware is already running on a board")
    parser.add_argument("--port", help="the serial port of the board's console")
    parser.add_argument("--baud", type=int, default=115200)
    parser.add_argument(
        "--touch",
        choices=("console", "human", "none", "prompted-console"),
        help="default: console under Renode, human on a board; none is a board with nobody at "
        "it (the checks that need a finger are skipped by name); prompted-console is for "
        "selftest_serial.py",
    )
    args = parser.parse_args()

    pin = os.environ.get("SIGNER_PIN", "")
    if len(pin) < 4:
        raise SystemExit("set SIGNER_PIN to the PIN the image was built with")

    on_board = args.no_renode or bool(args.port)
    if args.touch:
        touch = args.touch
    else:
        touch = "human" if on_board else "console"
    if not on_board and touch not in ("console", "none"):
        raise SystemExit("under Renode the finger is the console seam (--touch console)")

    renode = None
    if on_board:
        if not args.port:
            raise SystemExit("on a board, --port is the serial port of the console")
        transport = Serial(args.port, args.baud)
        device = Device(transport, booted_before=True)
    else:
        if not args.image:
            raise SystemExit("under Renode, give the image (or --no-renode --port ... for a board)")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        renode = Renode(args.image, port)
        device = Device(renode.transport, tail=renode.tail)

    fingers = {
        "console": ConsoleFinger,
        "human": HumanFinger,
        "none": NoFinger,
        "prompted-console": PromptedConsoleFinger,
    }
    session = Session(device, fingers[touch](), pin)
    try:
        session.run()
    except Ended as error:
        print(f"ENDED: {error.args[0]}", file=sys.stderr)
        session.results.append(("the session ran to the end", False))
    finally:
        if renode:
            renode.close()
        else:
            transport.close()

    passed = all(result is not False for _, result in session.results)
    print(
        json.dumps(
            {
                "all_passed": passed,
                "checks": sum(result is not None for _, result in session.results),
                "failed": [name for name, result in session.results if result is False],
                "skipped": [name for name, result in session.results if result is None],
            }
        )
    )
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
