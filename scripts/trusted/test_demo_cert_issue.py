#!/usr/bin/env python3
"""The demonstration's three-state checks, and what it says when one cannot run.

    cargo build -p trusted-sim
    python3 scripts/trusted/test_demo_cert_issue.py

A check of the demonstration is one of three things: verified (true),
verified false (false) or could not verify (null, with its reason under
"could_not_verify"). A verification library that is not installed is the
third, and was written as the second: with no `secp256k1` package the
demonstration exited 1 and said the Nostr signature was invalid, and said
nothing on stderr. The first part of this file checks the rule with verifiers
of its own; the second runs the demonstration against the simulator three
times: with the package made unimportable, with it rejecting every signature,
and as the host has it.
"""

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("demo", os.path.join(HERE, "demo_cert_issue.py"))
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)

# The one line the demonstration ends its stderr with.
SUMMARY = re.compile(
    r"demo_cert_issue: (\d+) checks: (\d+) verified, (\d+) verified false, "
    r"(\d+) could not verify; all_passed: (true|false|null); exit status (\d)")

# The demonstration imports secp256k1 when it verifies the Nostr signature.
# A module that is None in sys.modules cannot be imported: this is the one
# it finds missing, without uninstalling anything from the host.
RUN = "import runpy; sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')"
WITHOUT_SECP256K1 = "import sys; sys.modules['secp256k1'] = None; " + RUN
# The library imports, runs, and says the signature is bad.
REJECTING_SECP256K1 = (
    "import sys, secp256k1; "
    "secp256k1.PublicKey.schnorr_verify = lambda self, msg, sig, tag, raw=False: False; "
    + RUN
)


class Rejected(Exception):
    """What a verifier raises when it has run and found the signature bad."""


class Outcome(unittest.TestCase):
    """The rule itself, with a verifier that is a function of this file."""

    def test_a_verifier_that_accepts_is_true(self):
        results = {}
        demo.record(results, "a_signature", lambda lib: None, rejected=Rejected)
        self.assertEqual(results, {"a_signature": True})

    def test_a_verifier_that_rejects_is_false(self):
        def rejects(lib):
            raise Rejected("the signature is not the key's")

        results = {}
        demo.record(results, "a_signature", rejects, rejected=Rejected)
        self.assertEqual(results, {"a_signature": False})
        self.assertNotIn(demo.COULD_NOT_VERIFY, results)

    def test_a_library_that_cannot_be_imported_is_null_with_its_reason(self):
        def library():
            raise ImportError("No module named 'example'")

        def never(lib):
            self.fail("the verifier ran without its library")

        results = {}
        demo.record(results, "a_signature", never, library, rejected=Rejected,
                    install="python3 -m pip install example")
        self.assertIsNone(results["a_signature"])
        reason = results[demo.COULD_NOT_VERIFY]["a_signature"]
        self.assertIn("could not be imported", reason)
        self.assertIn("ImportError: No module named 'example'", reason)
        self.assertIn("python3 -m pip install example", reason)

    def test_the_verifier_gets_what_the_library_import_returned(self):
        seen = []

        def library():
            return "the module"

        demo.record({}, "a_signature", seen.append, library, rejected=Rejected)
        self.assertEqual(seen, ["the module"])

    def test_any_other_exception_stops_the_run(self):
        """A fault of the script or of the library is neither of the three:
        it is not swallowed as a verdict, nor skipped as a missing library."""

        def broken(lib):
            raise TypeError("schnorr_verify() takes 3 arguments")

        with self.assertRaises(TypeError):
            demo.record({}, "a_signature", broken, lambda: "the module", rejected=Rejected)

        def broken_library():
            raise OSError("the package's directory is unreadable")

        with self.assertRaises(OSError):
            demo.record({}, "a_signature", lambda lib: None, broken_library,
                        rejected=Rejected)

    def test_a_check_with_nothing_to_verify_is_null_with_its_reason(self):
        results = {"a_signature_issued": False}
        demo.could_not_run(results, "a_signature_valid",
                           "no signature was issued, so there was nothing to verify")
        self.assertEqual(results, {
            "a_signature_issued": False,
            "a_signature_valid": None,
            demo.COULD_NOT_VERIFY: {
                "a_signature_valid": "no signature was issued, so there was nothing to verify",
            },
        })

    def test_the_totals_and_the_exit_status_are_three_state(self):
        def totals(checks):
            results = dict(checks)
            code = demo.total(results)
            self.assertEqual(results["all_checks"], {
                name: value for name, value in checks.items()
                if isinstance(value, bool) or value is None})
            return (code, results["all_passed"], results["failed_checks"],
                    results[demo.COULD_NOT_VERIFY])

        self.assertEqual(totals({"a": True, "b": True, "sw": "0x9000"}), (0, True, [], {}))
        self.assertEqual(totals({"a": True, "b": False}), (1, False, ["b"], {}))
        # A null check is never a pass, even where no reason was written for it.
        self.assertEqual(totals({"a": True, "b": None}),
                         (0, None, [], {"b": "its reason was not written: a fault of this script"}))
        # A reason left under a check that is not null is dropped: the checks decide.
        results = {"a": True}
        results[demo.COULD_NOT_VERIFY] = {"a": "a reason written before the check was made"}
        code = demo.total(results)
        self.assertEqual((code, results["all_passed"], results[demo.COULD_NOT_VERIFY]),
                         (0, True, {}))
        # Totalling again changes nothing: what it wrote is not a check.
        results = {"a": True, "b": None}
        demo.total(results)
        before = dict(results)
        self.assertEqual(demo.total(results), 0)
        self.assertEqual(results, before)

        results = {"a": None, "b": False}
        results[demo.COULD_NOT_VERIFY] = {"a": "the library is not installed"}
        code = demo.total(results)
        self.assertEqual((code, results["all_passed"], results["failed_checks"]), (1, False, ["b"]))
        self.assertEqual(results[demo.COULD_NOT_VERIFY], {"a": "the library is not installed"})

    def test_what_did_not_run_is_always_in_the_results(self):
        results = {"a": True}
        demo.total(results)
        self.assertEqual(results[demo.COULD_NOT_VERIFY], {})
        self.assertEqual(results["failed_checks"], [])

    def test_the_totals_are_said_on_stderr_with_each_check_that_could_not_run(self):
        results = {"a_signature": None, "b_signature": False, "c_signature": True}
        results[demo.COULD_NOT_VERIFY] = {"a_signature": "no library"}
        code = demo.total(results)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            demo.say_totals(results, code)
        lines = err.getvalue().splitlines()
        self.assertEqual(lines[0],
                         "demo_cert_issue: 3 checks: 1 verified, 1 verified false, "
                         "1 could not verify; all_passed: false; exit status 1")
        self.assertEqual(lines[1:], ["  could not verify: a_signature: no library"])
        # With nothing left out, the totals are the whole of it.
        results = {"a_signature": True}
        code = demo.total(results)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            demo.say_totals(results, code)
        self.assertEqual(err.getvalue().splitlines(),
                         ["demo_cert_issue: 1 checks: 1 verified, 0 verified false, "
                          "0 could not verify; all_passed: true; exit status 0"])


class AgainstTheSimulator(unittest.TestCase):
    """The demonstration itself, with secp256k1 made unimportable, with it
    rejecting, and as the host has it. Each run starts a simulator of its own."""

    @classmethod
    def setUpClass(cls):
        if not os.path.exists(demo.SIM_BIN):
            raise unittest.SkipTest(
                f"{demo.SIM_BIN} is not built (cargo build -p trusted-sim); "
                "the demonstration was not run")

    def run_demo(self, prologue=None):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        out = tempfile.mkdtemp(prefix="signer-demo-test-")
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        if prologue:
            command = [sys.executable, "-c", prologue, demo.__file__,
                       "--out", out, "--port", str(port)]
        else:
            command = [sys.executable, demo.__file__, "--out", out, "--port", str(port)]
        run = subprocess.run(command, capture_output=True, text=True, timeout=180)
        with open(os.path.join(out, "results.json")) as file:
            results = json.load(file)
        return run, results

    def need_secp256k1(self):
        try:
            import secp256k1  # noqa: F401
        except ImportError as e:
            self.skipTest(f"secp256k1 cannot be imported here ({e}); not run")

    def summary(self, run):
        """The counts of the demonstration's last stderr line, as integers."""
        found = SUMMARY.search(run.stderr)
        self.assertIsNotNone(found, run.stderr)
        return tuple(int(value) if value.isdigit() else value
                     for value in found.groups())

    def test_without_secp256k1_the_nostr_signature_is_not_verified_and_that_is_said(self):
        run, results = self.run_demo(WITHOUT_SECP256K1)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(results["failed_checks"], [])
        self.assertEqual(results["all_passed"], None)
        self.assertEqual(list(results[demo.COULD_NOT_VERIFY]), ["nostr_signature_valid"])
        # The signature was issued and is 64 bytes; only its verification did not run.
        self.assertIs(results["nostr_signature_issued"], True)
        self.assertIsNone(results["nostr_signature_valid"])
        reason = results[demo.COULD_NOT_VERIFY]["nostr_signature_valid"]
        self.assertIn("could not be imported", reason)
        # What sys.modules holds None for: the message Python gives, with its class.
        self.assertIn("ModuleNotFoundError: import of secp256k1 halted; None in sys.modules", reason)
        self.assertIn("python3 -m pip install secp256k1", reason)
        # Every other check ran, and is true.
        self.assertIs(results["nostr_pubkey_available"], True)
        for name, value in results["all_checks"].items():
            if name != "nostr_signature_valid":
                self.assertIs(value, True, name)
        # Said out loud on stderr: the totals line, then the check and its reason.
        count = len(results["all_checks"])
        self.assertEqual(self.summary(run), (count, count - 1, 0, 1, "null", 0))
        self.assertEqual(run.stderr.splitlines()[1:],
                         [f"  could not verify: nostr_signature_valid: {reason}"])
        # stdout is the results, and nothing else.
        self.assertEqual(json.loads(run.stdout), results)

    def test_with_secp256k1_every_check_is_verified(self):
        self.need_secp256k1()
        run, results = self.run_demo()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(results["all_passed"], True)
        self.assertEqual(results["failed_checks"], [])
        self.assertEqual(results[demo.COULD_NOT_VERIFY], {})
        self.assertIs(results["nostr_signature_valid"], True)
        # stderr is the totals line, and nothing else.
        count = len(results["all_checks"])
        self.assertEqual(self.summary(run), (count, count, 0, 0, "true", 0))
        self.assertEqual(len(run.stderr.splitlines()), 1)
        self.assertEqual(json.loads(run.stdout), results)

    def test_a_nostr_signature_the_verifier_rejects_is_false_and_the_status_is_1(self):
        """The other outcome a skip must not be confused with: the library is
        there, it ran, and it said no."""
        self.need_secp256k1()
        run, results = self.run_demo(REJECTING_SECP256K1)
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertIs(results["nostr_signature_valid"], False)
        self.assertEqual(results["failed_checks"], ["nostr_signature_valid"])
        self.assertEqual(results["all_passed"], False)
        self.assertEqual(results[demo.COULD_NOT_VERIFY], {})
        # Nothing could not run, so nothing is said to have: the totals line alone.
        count = len(results["all_checks"])
        self.assertEqual(self.summary(run), (count, count - 1, 1, 0, "false", 1))
        self.assertEqual(len(run.stderr.splitlines()), 1)


if __name__ == "__main__":
    unittest.main()
