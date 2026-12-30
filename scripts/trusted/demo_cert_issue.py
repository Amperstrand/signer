#!/usr/bin/env python3
"""End-to-end demonstration of the trusted HSM/CA prototype.

Starts the trusted-sim headless terminal, then acts as the (untrusted) host:
generates a device key + PKCS#10 CSR, submits it over the profile APDU
surface, drives the local approval UI (console = stand-in for the touchscreen),
and verifies the issued certificate with OpenSSL.

Scenarios (all disposable, no production identities):
  1. issue-good        CSR -> review -> local approval -> certificate -> OpenSSL verify
  2. commit-before-approve  proves no signature without approval (SW 6982)
  3. double-approval        duplicate approval refused; commit still succeeds
  4. reject            host can only say no -> no certificate (SW 6985)
  5. cancel            explicit cancellation -> no certificate (SW 6985)
  6. policy-wrong-san  CSR outside allowed suffix -> policy rejected
  7. tampered-csr      flipped byte -> proof-of-possession rejected
  8. malformed-der     garbage content -> rejected (SW 6A80)
  9. oversized         total > MAX_CONTENT (64 KiB) -> rejected
 10. digest-signing    explicit digest-only approval; signature verified
 11. result-binding    result is cleared after cleanup
 12. no-approve-apdu   INS 0x54 is not implemented (6D00)
 13. malformed-apdu    Lc longer than the buffer -> 6700
 14. firmware-manifest semantic manifest review + DER signature verified
 15. pin-lockout       three wrong PINs -> 6983

Outputs into --out (default build/evidence):
  ca_root.pem, cert.pem, cert.pem.verify.txt, cert.pem.text.txt,
  review.png, approved.png, completed.png, rejected.png, cancelled.png,
  results.json (machine-readable), trusted-audit.jsonl

A check in results.json has one of three outcomes. `true`: verified. `false`:
verified false, the verifier ran and rejected. `null`: could not verify, and
the reason is under "could_not_verify": the library the check needs could
not be imported (secp256k1 verifies the Nostr signature, and a host may not
have it), or there was nothing to verify. The exit status is 1 only where a
check is false. A check that could not run leaves it 0, is said on stderr,
and makes "all_passed" null: the run does not claim what it did not check.
stderr ends with one line of totals, so a reader of a log sees a check that
could not run without parsing the results.
"""
import argparse, hashlib, json, os, socket, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
SIM_BIN = os.path.join(REPO, "target", "debug", "trusted-sim")

INS_BEGIN, INS_CHUNK, INS_REVIEW, INS_COMMIT = 0x50, 0x51, 0x52, 0x57
INS_RESULT_LEN, INS_RESULT_CHUNK, INS_STATUS = 0x58, 0x59, 0x5A
INS_REJECT, INS_CANCEL, INS_VERIFY, INS_SELECT = 0x55, 0x56, 0x20, 0xA4
AID = bytes([0xF0, 0x54, 0x54, 0x50, 0x01])
PIN = "123456"

# The reason of every check whose outcome is null, by check.
COULD_NOT_VERIFY = "could_not_verify"
# What `total` writes: not checks.
TOTALS = ("all_checks", "failed_checks", COULD_NOT_VERIFY, "all_passed")


def could_not_run(results, name, reason):
    """A check that was not made, and why: null, with its reason. What kept
    it from running is a check of its own, and false."""
    results[name] = None
    results.setdefault(COULD_NOT_VERIFY, {})[name] = reason


def record(results, name, verify, load=None, *, rejected, install=None):
    """Make a verification a check, with one of the three outcomes.

    `verify(library)` checks the signature, and raises `rejected` once it has
    run and found it bad. `load` imports the library it needs, where that is
    one the host may not have; what `load` returns is what `verify` is given.
    A library that cannot be imported says nothing about the signature: the
    check is null, its reason names the library and how to install it, and
    the run goes on. It used to be false, and the run ended 1: a missing
    package read as an invalid signature. Any other exception is neither of
    the three: it is a fault of this script or of the library, and it stops
    the run.
    """
    library = None
    if load is not None:
        try:
            library = load()
        except ImportError as e:
            reason = (f"the library that verifies it could not be imported "
                      f"({e.__class__.__name__}: {e})")
            if install:
                reason += f"; to run the check: {install}"
            could_not_run(results, name, reason)
            return None
    try:
        verify(library)
    except rejected:
        results[name] = False
    else:
        results[name] = True
    return results[name]


def total(results):
    """Write the totals of the checks into the results, and return the exit
    status. `all_checks` holds every check with its outcome, and
    `could_not_verify` is derived from it: every null check, with its reason
    (a null check without one is still not a pass, and says that its reason
    was not written). `all_passed` is true where every check is, false where
    one is false, and null where none is false but one could not verify. The
    status is 1 only where a check verified false: a library that is not
    installed is a gap in the host, not a verdict, and a signature that was
    not issued is already a check that is false."""
    checks = {name: value for name, value in results.items()
              if name not in TOTALS and (isinstance(value, bool) or value is None)}
    results["all_checks"] = checks
    results["failed_checks"] = sorted(
        name for name, value in checks.items() if value is False)
    reasons = results.get(COULD_NOT_VERIFY, {})
    results[COULD_NOT_VERIFY] = {
        name: reasons.get(name, "its reason was not written: a fault of this script")
        for name, value in sorted(checks.items()) if value is None}
    if results["failed_checks"]:
        results["all_passed"] = False
    elif results[COULD_NOT_VERIFY]:
        results["all_passed"] = None
    else:
        results["all_passed"] = True
    return 1 if results["failed_checks"] else 0


def say_totals(results, code):
    """Say the totals on stderr, then for each check that could not run,
    which one and why. stdout is the results and nothing else, for a reader
    that parses them; the exit status alone does not say that a check was
    left out, since it is 0 whether every check ran or one could not."""
    checks = results["all_checks"]
    verified = sum(1 for value in checks.values() if value is True)
    print(f"demo_cert_issue: {len(checks)} checks: {verified} verified, "
          f"{len(results['failed_checks'])} verified false, "
          f"{len(results[COULD_NOT_VERIFY])} could not verify; "
          f"all_passed: {json.dumps(results['all_passed'])}; exit status {code}",
          file=sys.stderr)
    for name, reason in results[COULD_NOT_VERIFY].items():
        print(f"  could not verify: {name}: {reason}", file=sys.stderr)


def apdu(cla, ins, p1=0, p2=0, data=b""):
    lc = len(data)
    return bytes([cla, ins, p1, p2, lc]) + data


class Card:
    def __init__(self, port):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.s.settimeout(10)

    def xch(self, apdu_bytes):
        msg = b"\x01" + apdu_bytes
        self.s.sendall(len(msg).to_be_bytes if False else len(msg).to_bytes(2, "big") + msg)
        hdr = self._read_exact(2)
        n = int.from_bytes(hdr, "big")
        body = self._read_exact(n)
        # Ok responses: data + SW(2) + 0x81 marker; Err responses: SW(2) + 0x81
        if len(body) >= 3 and body[-1] == 0x81:
            payload = body[:-1]
            sw = int.from_bytes(payload[-2:], "big")
            return payload[:-2], sw
        sw = (body[0] << 8) | body[1] if len(body) >= 2 else 0x6F00
        return b"", sw

    def _read_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.s.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("card socket closed")
            buf += chunk
        return buf


class Console:
    def __init__(self, proc):
        self.proc = proc

    def cmd(self, obj, expect_line=True):
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()
        if not expect_line:
            return None
        line = self.proc.stdout.readline().strip()
        if not line:
            raise RuntimeError("sim console closed")
        return json.loads(line)


def gen_key_and_csr(cn, san):
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = x509.CertificateSigningRequestBuilder().subject_name(name)
    builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    builder = builder.add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
        key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=False,
        crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
    csr = builder.sign(key, hashes.SHA256())
    der = csr.public_bytes(serialization.Encoding.DER)
    pem_key = key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return key, der, pem_key


def submit_csr(card, csr_der):
    """SELECT, VERIFY, BEGIN, CHUNK*, REVIEW. Returns (ok, detail)."""
    _, sw = card.xch(apdu(0x00, INS_SELECT, data=AID))
    if sw != 0x9000:
        return False, f"select failed {sw:#06x}"
    # PIN verify: tolerate no-op re-verification between sessions (the
    # backend PIN state persists); the terminal still enforces PIN for approve.
    _, sw = card.xch(apdu(0x80, INS_VERIFY, data=PIN.encode().ljust(8, b"\xFF")))
    _, sw = card.xch(apdu(0x80, INS_BEGIN, p1=0x01, data=len(csr_der).to_bytes(4, "big")))
    if sw != 0x9000:
        return False, f"begin failed {sw:#06x}"
    for i in range(0, len(csr_der), 255):
        _, sw = card.xch(apdu(0x80, INS_CHUNK, data=csr_der[i:i + 255]))
        if sw != 0x9000:
            return False, f"chunk failed {sw:#06x}"
    resp, sw = card.xch(apdu(0x80, INS_REVIEW))
    return (sw == 0x9000, {"sw": f"{sw:#06x}", "resp": resp.hex()})


def fetch_result(card):
    resp, sw = card.xch(apdu(0x80, INS_RESULT_LEN))
    if sw != 0x9000:
        return None
    length = int.from_bytes(resp[1:5], "big")
    out = b""
    off = 0
    while off < length:
        # Case-2 APDU: no Lc/data, Le defaults to 256 in the profile.
        chunk, sw = card.xch(apdu(0x80, INS_RESULT_CHUNK, p1=(off >> 8) & 0xFF, p2=off & 0xFF))
        if sw != 0x9000:
            return None
        out += chunk
        off += len(chunk)
    return out if len(out) == length else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(REPO, "build", "evidence"))
    ap.add_argument("--port", type=int, default=7432)
    ap.add_argument("--sim-bin", default=SIM_BIN)
    args = ap.parse_args()
    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)
    audit_path = os.path.join(out, "trusted-audit.jsonl")
    # A log is one device's, from its first record, and each run of this
    # demonstration is a new device: the simulator refuses an audit path that
    # already holds records. The evidence directory is kept between runs and
    # its files overwritten, so the last run's log goes the same way.
    if os.path.exists(audit_path):
        os.remove(audit_path)

    proc = subprocess.Popen([args.sim_bin, "--card-port", str(args.port),
                             "--fixtures", os.path.join(out, "fixtures"),
                             "--audit", audit_path],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True)
    time.sleep(1.0)
    console = Console(proc)
    card = Card(args.port)
    results = {}

    # ---------- scenario 1: issue-good ----------
    key, csr, key_pem = gen_key_and_csr("router-001.lab.invalid", "router-001.lab.invalid")
    ok, detail = submit_csr(card, csr)
    results["review_accepted"] = ok
    console.cmd({"cmd": "screenshot", "path": os.path.join(out, "review.png")})
    # scenario 2: commit BEFORE approval must fail
    resp, sw = card.xch(apdu(0x80, INS_COMMIT))
    results["commit_before_approval_sw"] = f"{sw:#06x}"
    results["no_signature_before_approval"] = sw != 0x9000
    # local approval (trusted UI)
    ev = console.cmd({"cmd": "approve"})
    results["local_approval"] = ev.get("event") == "approved"
    console.cmd({"cmd": "screenshot", "path": os.path.join(out, "approved.png")})
    # scenario 3: duplicate approval refused
    ev = console.cmd({"cmd": "approve"})
    results["duplicate_approval_refused"] = ev.get("event") == "error"
    resp, sw = card.xch(apdu(0x80, INS_COMMIT))
    results["commit_after_approval_sw"] = f"{sw:#06x}"
    if sw == 0x9000:
        cert_der = fetch_result(card)
    else:
        cert_der = None
    results["certificate_issued"] = cert_der is not None and len(cert_der) > 100
    console.cmd({"cmd": "screenshot", "path": os.path.join(out, "completed.png")})

    ca_pem = os.path.join(out, "fixtures", "ca_root.pem")
    if cert_der:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        _c = x509.load_der_x509_certificate(cert_der)
        with open(os.path.join(out, "cert.pem"), "wb") as f:
            f.write(_c.public_bytes(serialization.Encoding.PEM))
        with open(os.path.join(out, "cert.der"), "wb") as f:
            f.write(cert_der)
        with open(os.path.join(out, "device_key.pem"), "wb") as f:
            f.write(key_pem)
        # ---------- independent OpenSSL verification ----------
        v = subprocess.run(["openssl", "verify", "-CAfile", ca_pem,
                            os.path.join(out, "cert.pem")], capture_output=True, text=True)
        results["openssl_verify_rc"] = v.returncode
        results["openssl_verify_ok"] = v.returncode == 0
        open(os.path.join(out, "cert.pem.verify.txt"), "w").write(v.stdout + v.stderr)
        t = subprocess.run(["openssl", "x509", "-in", os.path.join(out, "cert.pem"),
                            "-noout", "-text"], capture_output=True, text=True)
        open(os.path.join(out, "cert.pem.text.txt"), "w").write(t.stdout)
        # Check the parsed certificate, not OpenSSL's human-readable text:
        # the text layout changed across OpenSSL versions.
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        results["cert_subject_correct"] = (
            _c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            == "router-001.lab.invalid"
        )
        results["cert_san_correct"] = (
            x509.DNSName("router-001.lab.invalid")
            in _c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        )
        results["cert_ku_correct"] = (
            _c.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature
        )
        results["cert_bc_ee"] = not _c.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value.ca
        results["cert_key_p256"] = (
            isinstance(_c.public_key(), ec.EllipticCurvePublicKey)
            and isinstance(_c.public_key().curve, ec.SECP256R1)
        )
        # issued cert pubkey == CSR pubkey (independent check)
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        cert = x509.load_pem_x509_certificate(open(os.path.join(out, "cert.pem"), "rb").read())
        csr_obj = x509.load_der_x509_csr(csr)
        results["pubkey_matches_csr"] = (cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            == csr_obj.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))
        console.cmd({"cmd": "cleanup"})

    # ---------- scenario 4: reject ----------
    key2, csr2, _ = gen_key_and_csr("router-002.lab.invalid", "router-002.lab.invalid")
    ok, _ = submit_csr(card, csr2)
    ev = console.cmd({"cmd": "reject"})
    results["local_reject"] = ev.get("event") == "rejected"
    console.cmd({"cmd": "screenshot", "path": os.path.join(out, "rejected.png")})
    resp, sw = card.xch(apdu(0x80, INS_COMMIT))
    results["reject_no_signature"] = sw != 0x9000
    console.cmd({"cmd": "cleanup"})

    # ---------- scenario 5: cancel ----------
    key3, csr3, _ = gen_key_and_csr("router-003.lab.invalid", "router-003.lab.invalid")
    ok, _ = submit_csr(card, csr3)
    ev = console.cmd({"cmd": "cancel"})
    results["local_cancel"] = ev.get("event") == "cancelled"
    console.cmd({"cmd": "screenshot", "path": os.path.join(out, "cancelled.png")})
    resp, sw = card.xch(apdu(0x80, INS_COMMIT))
    results["cancel_no_signature"] = sw != 0x9000
    console.cmd({"cmd": "cleanup"})

    # ---------- scenario 6: policy-wrong-san ----------
    key4, csr4, _ = gen_key_and_csr("evil.example.com", "evil.example.com")
    ok, detail = submit_csr(card, csr4)
    sw6 = detail["sw"] if isinstance(detail, dict) else str(detail)
    results["policy_reject_wrong_san"] = (not ok) and "0x6985" in str(sw6)
    resp, sw = card.xch(apdu(0x80, INS_COMMIT))
    results["policy_reject_no_signature"] = sw != 0x9000

    # ---------- scenario 7: tampered-csr ----------
    bad = bytearray(csr)
    bad[-1] ^= 0x01
    ok, detail = submit_csr(card, bytes(bad))
    sw7 = detail["sw"] if isinstance(detail, dict) else str(detail)
    results["tampered_csr_rejected"] = (not ok) and "0x6985" in str(sw7)

    # ---------- scenario 8: malformed-der ----------
    _, sw = card.xch(apdu(0x00, INS_SELECT, data=AID))
    _, sw = card.xch(apdu(0x80, INS_BEGIN, p1=0x01, data=(16).to_bytes(4, "big")))
    card.xch(apdu(0x80, INS_CHUNK, data=b"\xDE\xAD\xBE\xEF" * 4))
    resp, sw = card.xch(apdu(0x80, INS_REVIEW))
    results["malformed_der_rejected"] = sw == 0x6A80

    # ---------- scenario 9: oversized ----------
    _, sw = card.xch(apdu(0x80, INS_BEGIN, p1=0x01, data=(70000).to_bytes(4, "big")))
    results["oversized_rejected"] = sw == 0x6A80

    # ---------- scenario 10: explicit digest signing (HSM path) ----------
    # The host computes a digest; the terminal sees only the digest and the
    # trusted UI labels it "DIGEST ONLY". The signature is over the digest.
    message = b"firmware-release-test"
    digest = hashlib.sha256(message).digest()
    _, sw = card.xch(apdu(0x00, INS_SELECT, data=AID))
    _, sw = card.xch(apdu(0x80, INS_VERIFY, data=PIN.encode().ljust(8, b"\xFF")))
    _, sw = card.xch(apdu(0x80, INS_BEGIN, p1=0x02, p2=0x02, data=(32).to_bytes(4, "big")))
    results["digest_begin"] = sw == 0x9000
    _, sw = card.xch(apdu(0x80, INS_CHUNK, data=digest))
    results["digest_chunk"] = sw == 0x9000
    _, sw = card.xch(apdu(0x80, INS_REVIEW))
    results["digest_review_accepted"] = sw == 0x9000
    # commit before approval must fail on the digest path too
    _, sw = card.xch(apdu(0x80, INS_COMMIT))
    results["digest_no_signature_before_approval"] = sw != 0x9000
    ev = console.cmd({"cmd": "approve"})
    results["digest_local_approval"] = ev.get("event") == "approved"
    _, sw = card.xch(apdu(0x80, INS_COMMIT))
    results["digest_commit"] = sw == 0x9000
    raw_sig = fetch_result(card) if sw == 0x9000 else None
    results["digest_signature_issued"] = raw_sig is not None and len(raw_sig) == 64
    if raw_sig:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature
        from cryptography.hazmat.primitives import hashes
        from cryptography.exceptions import InvalidSignature
        ca_pub = x509.load_pem_x509_certificate(open(ca_pem, "rb").read()).public_key()
        # The terminal returns the fixed-width r||s form; the host's
        # verification API expects DER. The digest itself was signed.
        der_sig = encode_dss_signature(int.from_bytes(raw_sig[:32], "big"),
                                       int.from_bytes(raw_sig[32:], "big"))

        def verify_digest(_):
            ca_pub.verify(der_sig, digest, ec.ECDSA(Prehashed(hashes.SHA256())))

        record(results, "digest_signature_valid", verify_digest, rejected=InvalidSignature)
    else:
        could_not_run(results, "digest_signature_valid",
                      "no signature was issued (digest_signature_issued is false), "
                      "so there was nothing to verify")
    console.cmd({"cmd": "cleanup"})

    # ---------- scenario 11: result is bound to the completed session ----------
    _, sw = card.xch(apdu(0x80, INS_RESULT_LEN))
    results["result_cleared_after_cleanup"] = sw == 0x6985

    # ---------- scenario 12: there is no host-callable APPROVE ----------
    _, sw = card.xch(apdu(0x80, 0x54))
    results["approve_apdu_absent"] = sw == 0x6D00

    # ---------- scenario 13: malformed APDU (Lc longer than the buffer) ----------
    _, sw = card.xch(bytes([0x80, 0x51, 0x00, 0x00, 0xFF, 0x01]))
    results["malformed_apdu_rejected"] = sw == 0x6700

    # ---------- scenario 14: firmware-release manifest ----------
    manifest = (
        b"SGNFW1"
        + struct.pack(">H", 1)
        + bytes([len(b"stm32f469")]) + b"stm32f469"
        + bytes([len(b"2026.12.19")]) + b"2026.12.19"
        + struct.pack(">Q", 1024)
        + bytes([0xCD]) * 32
        + struct.pack(">Q", 7)
    )
    _, sw = card.xch(apdu(0x00, INS_SELECT, data=AID))
    _, sw = card.xch(apdu(0x80, INS_VERIFY, data=PIN.encode().ljust(8, b"\xFF")))
    _, sw = card.xch(apdu(0x80, INS_BEGIN, p1=0x16, p2=0x01, data=len(manifest).to_bytes(4, "big")))
    results["firmware_manifest_begin"] = sw == 0x9000
    for i in range(0, len(manifest), 255):
        _, sw = card.xch(apdu(0x80, INS_CHUNK, data=manifest[i:i + 255]))
        if sw != 0x9000:
            break
    results["firmware_manifest_chunk"] = sw == 0x9000
    _, sw = card.xch(apdu(0x80, INS_REVIEW))
    results["firmware_manifest_review_accepted"] = sw == 0x9000
    _, sw = card.xch(apdu(0x80, INS_COMMIT))
    results["firmware_manifest_no_signature_before_approval"] = sw != 0x9000
    ev = console.cmd({"cmd": "approve"})
    results["firmware_manifest_local_approval"] = ev.get("event") == "approved"
    _, sw = card.xch(apdu(0x80, INS_COMMIT))
    results["firmware_manifest_commit"] = sw == 0x9000
    fw_sig = fetch_result(card) if sw == 0x9000 else None
    results["firmware_manifest_signature_issued"] = fw_sig is not None and len(fw_sig) > 64
    if fw_sig:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
        from cryptography.hazmat.primitives import hashes
        from cryptography.exceptions import InvalidSignature
        ca_pub = x509.load_pem_x509_certificate(open(ca_pem, "rb").read()).public_key()

        def verify_manifest(_):
            ca_pub.verify(fw_sig, hashlib.sha256(manifest).digest(),
                          ec.ECDSA(Prehashed(hashes.SHA256())))

        record(results, "firmware_manifest_signature_valid", verify_manifest,
               rejected=InvalidSignature)
    else:
        could_not_run(results, "firmware_manifest_signature_valid",
                      "no signature was issued (firmware_manifest_signature_issued "
                      "is false), so there was nothing to verify")
    console.cmd({"cmd": "cleanup"})

    # ---------- scenario 15: Nostr event signing ----------
    ev = console.cmd({"cmd": "nostr-pubkey"})
    nostr_pubkey = ev.get("pubkey")
    results["nostr_pubkey_available"] = isinstance(nostr_pubkey, str) and len(nostr_pubkey) == 64
    if nostr_pubkey:
        created_at = int(time.time())
        tags = [["t", "signer"], ["client", "signer-demo"]]
        content = "Hello from the trusted signer"
        nostr_event = {
            "pubkey": nostr_pubkey,
            "created_at": created_at,
            "kind": 1,
            "tags": tags,
            "content": content,
        }
        event_bytes = json.dumps(nostr_event, separators=(",", ":"), ensure_ascii=False).encode()
        _, sw = card.xch(apdu(0x00, INS_SELECT, data=AID))
        _, sw = card.xch(apdu(0x80, INS_VERIFY, data=PIN.encode().ljust(8, b"\xFF")))
        _, sw = card.xch(apdu(0x80, INS_BEGIN, p1=0x17, p2=0x03, data=len(event_bytes).to_bytes(4, "big")))
        results["nostr_begin"] = sw == 0x9000
        for i in range(0, len(event_bytes), 255):
            _, sw = card.xch(apdu(0x80, INS_CHUNK, data=event_bytes[i:i + 255]))
            if sw != 0x9000:
                break
        results["nostr_chunk"] = sw == 0x9000
        _, sw = card.xch(apdu(0x80, INS_REVIEW))
        results["nostr_review_accepted"] = sw == 0x9000
        _, sw = card.xch(apdu(0x80, INS_COMMIT))
        results["nostr_no_signature_before_approval"] = sw != 0x9000
        ev2 = console.cmd({"cmd": "approve"})
        results["nostr_local_approval"] = ev2.get("event") == "approved"
        _, sw = card.xch(apdu(0x80, INS_COMMIT))
        results["nostr_commit"] = sw == 0x9000
        nostr_sig = fetch_result(card) if sw == 0x9000 else None
        results["nostr_signature_issued"] = nostr_sig is not None and len(nostr_sig) == 64
        if nostr_sig:
            canonical = json.dumps([0, nostr_pubkey, created_at, 1, tags, content],
                                   separators=(",", ":"), ensure_ascii=False).encode()
            event_id = hashlib.sha256(canonical).digest()
            from cryptography.exceptions import InvalidSignature

            def load_secp256k1():
                import secp256k1
                return secp256k1

            def verify_nostr(secp256k1):
                pk = secp256k1.PublicKey(b"\x02" + bytes.fromhex(nostr_pubkey), True)
                if not pk.schnorr_verify(event_id, nostr_sig, None, True):
                    raise InvalidSignature

            record(results, "nostr_signature_valid", verify_nostr, load_secp256k1,
                   rejected=InvalidSignature, install="python3 -m pip install secp256k1")
        else:
            could_not_run(results, "nostr_signature_valid",
                          "no signature was issued (nostr_signature_issued is false), "
                          "so there was nothing to verify")

        # A kind outside the device policy is rejected before approval.
        bad_event = dict(nostr_event, kind=2)
        bad_bytes = json.dumps(bad_event, separators=(",", ":"), ensure_ascii=False).encode()
        _, sw = card.xch(apdu(0x80, INS_BEGIN, p1=0x17, p2=0x03, data=len(bad_bytes).to_bytes(4, "big")))
        for i in range(0, len(bad_bytes), 255):
            card.xch(apdu(0x80, INS_CHUNK, data=bad_bytes[i:i + 255]))
        _, sw = card.xch(apdu(0x80, INS_REVIEW))
        results["nostr_policy_reject_wrong_kind"] = sw == 0x6985
        console.cmd({"cmd": "cleanup"})
    else:
        # Without a published key there is no Nostr scenario to run. These
        # were not checked, which is not that they were checked and failed:
        # nostr_pubkey_available is, and is false.
        for key in ("nostr_begin", "nostr_chunk", "nostr_review_accepted",
                    "nostr_no_signature_before_approval", "nostr_local_approval",
                    "nostr_commit", "nostr_signature_issued", "nostr_signature_valid",
                    "nostr_policy_reject_wrong_kind"):
            could_not_run(results, key,
                          "the device published no Nostr key (nostr_pubkey_available "
                          "is false), so the Nostr scenario was not run")

    # ---------- scenario 16: PIN lockout ----------
    _, sw = card.xch(apdu(0x00, INS_SELECT, data=AID))
    last_sw = None
    for _ in range(3):
        _, last_sw = card.xch(apdu(0x80, INS_VERIFY, data=b"000000".ljust(8, b"\xFF")))
    results["pin_lockout"] = last_sw == 0x6983

    # shutdown
    try:
        console.cmd({"cmd": "cancel"}, expect_line=False)
        proc.stdin.close()
    except Exception:
        pass
    proc.wait(timeout=5)

    code = total(results)
    with open(os.path.join(out, "results.json"), "w") as f:
        json.dump(results, f, indent=2, sort_keys=True)
    print(json.dumps(results, indent=2, sort_keys=True))
    say_totals(results, code)
    if proc.poll() is None:
        proc.kill()
    sys.exit(code)


if __name__ == "__main__":
    main()
