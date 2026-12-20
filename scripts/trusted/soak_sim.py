#!/usr/bin/env python3
"""The simulator's memory while it signs many times, seen from outside.

The simulator is the long-lived process behind the PKCS#11 module: a CA
keeps one alive for a whole login. Its card logic is the device's, whose
heap is counted on the host (`crates/trusted-card/tests/soak.rs`); this
looks at what is the simulator's own, the TCP card surface and the audit
file, by the only means it gives: its resident size, read from the kernel
before, during and after many signatures.

    cargo build -p trusted-sim
    python3 scripts/trusted/soak_sim.py [signatures]

It passes if the simulator signed every time and its resident size grew
by less than half a megabyte from a tenth of the way in to the end. The
client is the demonstration's, which was written from `docs/apdu.md`
alone.

Measured on 2026-12-20: 20,000 signatures in 18.8 s, resident size 3908 kB
a tenth of the way in and at the end.
"""

import importlib.util
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("demo", os.path.join(HERE, "demo_cert_issue.py"))
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)

SELECT = bytes.fromhex("00A4040005F054545001")
VERIFY = bytes.fromhex("8020000008") + b"123456" + b"\xff\xff"
BEGIN_DIGEST = bytes([0x80, 0x50, 0x02, 0x02, 0x04]) + (32).to_bytes(4, "big")
REVIEW = bytes.fromhex("80520000")
COMMIT = bytes.fromhex("80570000")
RESULT_LEN = bytes.fromhex("80580000")
RESULT_CHUNK = bytes.fromhex("80590000")
DEAUTH = bytes.fromhex("805C0000")


def resident_kib(pid):
    """The kernel's account of the process's resident memory."""
    with open(f"/proc/{pid}/status") as status:
        for line in status:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    raise RuntimeError("no VmRSS in the kernel's status")


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    port = 7997
    work = tempfile.mkdtemp(prefix="signer-soak-sim-")
    sim = subprocess.Popen(
        [
            demo.SIM_BIN,
            "--card-port",
            str(port),
            "--auto-approve",
            "--fixtures",
            os.path.join(work, "fixtures"),
            "--audit",
            os.path.join(work, "audit.jsonl"),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        time.sleep(1.0)
        card = demo.Card(port)

        def exchange(apdu):
            data, sw = card.xch(apdu)
            return sw, data

        def sign(number):
            assert exchange(SELECT)[0] == 0x9000
            assert exchange(VERIFY)[0] == 0x9000
            assert exchange(BEGIN_DIGEST)[0] == 0x9000
            assert exchange(bytes([0x80, 0x51, 0, 0, 32]) + number.to_bytes(4, "big") * 8)[0] == 0x9000
            assert exchange(REVIEW)[0] == 0x9000
            sw, _ = exchange(COMMIT)
            assert sw == 0x9000, f"{sw:#06x}"  # approved automatically
            assert exchange(RESULT_LEN)[0] == 0x9000
            sw, signature = exchange(RESULT_CHUNK)
            assert sw == 0x9000 and len(signature) == 64, (hex(sw), len(signature))
            assert exchange(DEAUTH)[0] == 0x9000

        started = time.time()
        first = None
        for number in range(count):
            sign(number)
            if number == count // 10:
                first = resident_kib(sim.pid)
        last = resident_kib(sim.pid)
        grew = last - first
        print(
            f"{count} signatures in {time.time() - started:.1f} s; resident size "
            f"{first} kB a tenth of the way in, {last} kB at the end"
        )
        if grew >= 512:
            raise SystemExit(f"the simulator grew by {grew} kB while signing")
        print("soak-sim: the simulator's memory did not grow while signing")
    finally:
        if sim.stdin:
            sim.stdin.close()
        sim.terminate()
        sim.wait()
        import shutil

        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
