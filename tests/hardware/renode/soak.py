#!/usr/bin/env python3
"""Soak the firmware's card under Renode: many sessions on one device.

The Renode lane plays each flow once. This plays them again and again on
the same emulated device, to look for what shows only with time: a leak or
fragmentation in the heap (every request reserves a buffer, every review
is laid out, every tick lays the display out again), a queue that fills,
a login or a result that outlives its session.

Each round signs a digest, logs out, is refused before the PIN, logs in
again, and asks for a key the device does not have; every third round
also issues a certificate and signs a manifest. Every signature is
verified on the host under the key the device published.

    SIGNER_PIN=<pin> python3 tests/hardware/renode/soak.py <image> [rounds]

The image is the one the Renode lane builds (without the panel, with
`test-touch`), and it must have been built with the same `SIGNER_PIN`.
What a pass proves is the firmware's own logic on an emulated chip, over
time; nothing about a board, whose allocator behaviour is the same code
but whose timing is real.
"""

import importlib.util
import json
import os
import socket
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("console", os.path.join(HERE, "console.py"))
console = importlib.util.module_from_spec(spec)
spec.loader.exec_module(console)
console.TRACE = False

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import (  # noqa: E402
    Prehashed,
    encode_dss_signature,
)


def main():
    image = sys.argv[1]
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 50
    pin = os.environ.get("SIGNER_PIN", "")
    if len(pin) < 4:
        raise SystemExit("set SIGNER_PIN to the PIN the image was built with")
    login = "8020000008" + pin.encode().hex().ljust(16, "f")

    with open(os.path.join(console.ROOT, "crates/trusted-ca/fixtures/csr_good.der"), "rb") as fixture:
        request = fixture.read()
    manifest = (
        b"SGNFW1"
        + (1).to_bytes(2, "big")
        + bytes([9]) + b"stm32f469"
        + bytes([10]) + b"2026.12.19"
        + (1024).to_bytes(8, "big")
        + bytes([0xCD]) * 32
        + (7).to_bytes(8, "big")
    )

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    renode = console.Renode(image, port)
    device = console.Device(renode.transport, tail=renode.tail)
    finger = console.ConsoleFinger()

    def sign(app, mech, payload):
        word, _ = device.submit(app, mech, payload)
        if word != 0x9000:
            raise RuntimeError(f"submitting {app:02x}: {word:04X}")
        finger.press(device, console.APPROVE, 6, "APPROVE")
        finger.lift(device)
        word, _ = device.apdu("80570000")
        if word != 0x9000:
            raise RuntimeError(f"committing {app:02x}: {word:04X}")
        word, out = device.result()
        if word != 0x9000 or not out:
            raise RuntimeError(f"fetching {app:02x}: {word:04X}, {len(out)} bytes")
        return out

    def expects(request, word):
        got = device.apdu(request)[0]
        if got != word:
            raise RuntimeError(f"{request}: {got:04X}, not {word:04X}")

    signed = {"digest": 0, "certificate": 0, "manifest": 0}
    done = 0
    started = time.time()
    seconds = None
    try:
        boot = json.loads(device.line())
        if boot.get("event") != "boot" or boot.get("pin") is not True:
            raise RuntimeError(f"the device did not boot with a PIN: {boot}")
        expects("00A4040005F054545001", 0x9000)
        word, point = device.apdu("805B0100")
        if word != 0x9000:
            raise RuntimeError(f"no public key: {word:04X}")
        public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point[1:])
        expects(login, 0x9000)

        started = time.time()
        for round_ in range(rounds):
            digest = bytes((round_ + k) & 0xFF for k in range(32))
            signature = sign(0x02, 0x02, digest)
            r = int.from_bytes(signature[:32], "big")
            s_ = int.from_bytes(signature[32:], "big")
            public.verify(
                encode_dss_signature(r, s_), digest, ec.ECDSA(Prehashed(hashes.SHA256()))
            )
            signed["digest"] += 1
            if round_ % 3 == 0:
                certificate = x509.load_der_x509_certificate(sign(0x01, 0x01, request))
                public.verify(
                    certificate.signature,
                    certificate.tbs_certificate_bytes,
                    ec.ECDSA(hashes.SHA256()),
                )
                signed["certificate"] += 1
                public.verify(sign(0x16, 0x01, manifest), manifest, ec.ECDSA(hashes.SHA256()))
                signed["manifest"] += 1
            # Leave as a host must, and come back as one must: the logout
            # ends the login, the PIN is needed again, and the device has
            # no Nostr key however often it is asked.
            expects("805C0000", 0x9000)
            expects("805002020400000020", 0x6982)
            expects(login, 0x9000)
            expects("805B0200", 0x6A86)
            done += 1
            if done % 25 == 0:
                print(f"  {done} rounds, {time.time() - started:.0f} s", flush=True)
        seconds = round(time.time() - started)

        # Afterwards the device is as it was: idle, logged in, and saying
        # the same of itself as at boot.
        status = json.loads(device.settle("S", quiet=0.5)[-1])
        if status.get("screen") != "idle" or status.get("pin") is not True:
            raise RuntimeError(f"not idle and logged in at the end: {status}")
        again = json.loads(device.settle("B", quiet=0.5)[-1])
        if again != boot:
            raise RuntimeError(f"the boot line changed: {again}")
        failed = []
    except Exception as error:  # noqa: BLE001
        failed = [repr(error)[:400]]
        print(f"ENDED: {failed[0]}", file=sys.stderr)
    finally:
        renode.close()

    print(
        json.dumps(
            {
                "all_passed": not failed,
                "rounds": done,
                "seconds": seconds,
                "signed": signed,
                "failed": failed,
            }
        )
    )
    sys.exit(0 if not failed else 1)


if __name__ == "__main__":
    main()
