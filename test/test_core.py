import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from src.core import classify_403, parse_version, summarize, version_below

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


class ParseVersionTests(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(parse_version("0.165.0"), (0, 165, 0))

    def test_leading_v_and_suffix(self):
        self.assertEqual(parse_version("v1.2.3-beta"), (1, 2, 3))

    def test_empty_and_garbage(self):
        self.assertEqual(parse_version(""), ())
        self.assertEqual(parse_version(None), ())
        self.assertEqual(parse_version("abc"), ())


class VersionBelowTests(unittest.TestCase):
    def test_below(self):
        self.assertTrue(version_below("0.120.0", "0.165.0"))

    def test_equal_and_above(self):
        self.assertFalse(version_below("0.165.0", "0.165.0"))
        self.assertFalse(version_below("1.0.0", "0.165.0"))

    def test_zero_padding(self):
        self.assertTrue(version_below("1.2", "1.2.1"))
        self.assertFalse(version_below("1.2.0", "1.2"))

    def test_unparseable_is_false(self):
        self.assertFalse(version_below("", "1.0"))
        self.assertFalse(version_below("1.0", ""))


class ClassifyTests(unittest.TestCase):
    def test_not_403(self):
        r = classify_403({"status_code": 401})
        self.assertEqual(r["verdict"], "not_403")
        self.assertEqual(r["confidence"], "high")

    def test_retry_newer_ok_is_version_gate(self):
        r = classify_403({"status_code": 403,
                          "retry_with_newer_version": "ok"})
        self.assertEqual(r["verdict"], "version_gate")
        self.assertEqual(r["confidence"], "high")
        self.assertEqual(r["next_probes"], [])

    def test_other_account_ok_newer_still_403_is_binding(self):
        r = classify_403({"status_code": 403,
                          "retry_with_newer_version": "still_403",
                          "retry_with_other_account": "ok"})
        self.assertEqual(r["verdict"], "account_binding")
        self.assertEqual(r["confidence"], "high")

    def test_below_minimum_with_version_message(self):
        r = classify_403({"status_code": 403,
                          "error_message": "client version too old",
                          "client_version": "0.120.0",
                          "min_version": "0.165.0"})
        self.assertEqual(r["verdict"], "version_gate")
        self.assertEqual(r["confidence"], "medium")

    def test_below_minimum_without_message_hint_is_inconclusive(self):
        r = classify_403({"status_code": 403, "error_message": "nope",
                          "client_version": "0.120.0",
                          "min_version": "0.165.0"})
        self.assertEqual(r["verdict"], "inconclusive")

    def test_binding_message(self):
        r = classify_403({"status_code": 403,
                          "error_message": "account not bound; bind first"})
        self.assertEqual(r["verdict"], "account_binding")

    def test_permission_message(self):
        r = classify_403({"status_code": 403,
                          "error_message": "missing required scope"})
        self.assertEqual(r["verdict"], "permission_denied")

    def test_inconclusive_lists_missing_probes_in_order(self):
        r = classify_403({"status_code": 403})
        self.assertEqual(r["verdict"], "inconclusive")
        self.assertEqual(len(r["next_probes"]), 3)
        self.assertIn("version identifier", r["next_probes"][0])
        self.assertIn("another account", r["next_probes"][1])

    def test_probe_evidence_beats_message_guess(self):
        r = classify_403({"status_code": 403,
                          "error_message": "account not bound",
                          "retry_with_newer_version": "ok"})
        self.assertEqual(r["verdict"], "version_gate")

    def test_summarize(self):
        r = classify_403({"status_code": 403,
                          "retry_with_newer_version": "ok"})
        self.assertEqual(summarize(r),
                         "verdict=version_gate confidence=high")


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "src", "cli.py"), *args],
            capture_output=True, text=True)

    def test_cli_classified_exit_0(self):
        p = self.run_cli("--retry-newer", "ok", "--json")
        self.assertEqual(p.returncode, 0)
        self.assertIn('"version_gate"', p.stdout)

    def test_cli_inconclusive_exit_1(self):
        p = self.run_cli()
        self.assertEqual(p.returncode, 1)
        self.assertIn("inconclusive", p.stdout)

    def test_cli_not_403_exit_2(self):
        p = self.run_cli("--status", "500")
        self.assertEqual(p.returncode, 2)


if __name__ == "__main__":
    unittest.main()
