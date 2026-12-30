import json
from pathlib import Path
import subprocess
import sys
import unittest

from preflight import check, report

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "examples/demo-resource-binding.json"


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads(FIXTURE.read_text())

    def state(self, observation):
        self.config["resource_binding_observation"] = observation
        return report(self.config, check(self.config), strict=True)

    def test_complete_match_is_evidence_only(self):
        data = self.state({"expected_resource": "r1", "requested_resource": "r1",
                           "audiences": ["r1", "r2"]})
        self.assertEqual(data["evidence"]["resource_binding"]["status"], "PASS")
        self.assertEqual(data["evidence"]["oauth_end_to_end"]["status"], "UNVERIFIED")

    def test_missing_is_not_a_failure(self):
        self.config.pop("resource_binding_observation")
        data = report(self.config, check(self.config), strict=True)
        self.assertEqual(data["evidence"]["resource_binding"]["status"], "UNVERIFIED")
        self.assertEqual(data["status"], "pass")
        for obs in ({}, {"expected_resource": "r1", "audiences": ["r1"]}):
            self.assertEqual(self.state(obs)["evidence"]["resource_binding"]["status"], "UNVERIFIED")

    def test_independent_mismatches(self):
        for obs, code in [
            ({"expected_resource": "r1", "requested_resource": "r2"}, "REQUEST_RESOURCE_MISMATCH"),
            ({"expected_resource": "r1", "audiences": ["r2"]}, "AUDIENCE_RESOURCE_MISMATCH"),
            ({"expected_resource": "r1", "audiences": []}, "AUDIENCE_RESOURCE_MISMATCH"),
        ]:
            with self.subTest(code=code, obs=obs):
                data = self.state(obs)
                self.assertEqual(data["evidence"]["resource_binding"], {"status": "FAIL", "reason": code})
                self.assertEqual(data["evidence"]["metadata"]["status"], "PASS")
                self.assertEqual(data["status"], "fail")

    def test_malformed_observations_fail_without_echo(self):
        for obs in (None, [], {"expected_resource": 1}, {"audiences": "r1"},
                    {"extra": "sensitive-marker"}, {"audiences": ["sensitive-marker"]}):
            data = self.state(obs)
            self.assertEqual(data["evidence"]["resource_binding"]["reason"], "BINDING_OBSERVATION_INVALID")
            self.assertNotIn("sensitive-marker", json.dumps(data))

    def test_cli(self):
        for output in ("json", "text"):
            result = subprocess.run([sys.executable, str(ROOT / "preflight.py"), str(FIXTURE),
                                     "--strict", "--format", output], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("SUPPLIED_RESOURCE_BINDING_AGREES_ONLY", result.stdout)
        rejected = subprocess.run([sys.executable, str(ROOT / "preflight.py"),
                                   str(ROOT / "examples/demo-mismatch.json"), "--format", "text"],
                                  capture_output=True, text=True)
        self.assertEqual(rejected.returncode, 1)
        self.assertIn("REDIRECT_MISMATCH (TRAILING_SLASH)", rejected.stdout)
        self.assertNotIn("client.example", rejected.stdout)

    def test_redirect_subtype_and_strict_comparison(self):
        cases = [
            ("https://hide.example/path/?x=hide", ["https://hide.example/path?x=hide"], "TRAILING_SLASH"),
            ("https://hide.example/path?x=hide", ["https://hide.example/path/?x=hide"], "TRAILING_SLASH"),
            ("http://hide.example/path", ["https://hide.example/path"], "HTTP_HTTPS"),
            ("https://hide.example/path", ["http://hide.example/path"], "HTTP_HTTPS"),
            ("https://hide.example/path", ["https://hide.example/%70ath"], "OTHER"),
            ("https://hide.example/path", ["https://hide.example/path/", "http://hide.example/path"], "OTHER"),
            ("https://hide.example/path", ["https://hide.example/path", "https://hide.example/path/"], None),
            ("http://hide.example/path", ["http://hide.example/path"], None),
        ]
        for actual, registered, subtype in cases:
            with self.subTest(actual=actual, registered=registered):
                self.config.update(redirect_uri=actual, registered_redirect_uris=registered)
                findings = check(self.config)
                mismatch = next((f for f in findings if f["code"] == "REDIRECT_MISMATCH"), None)
                self.assertEqual(mismatch and mismatch["subtype"], subtype)
                if actual.startswith("http:"):
                    self.assertIn("REDIRECT_URL", {f["code"] for f in findings})
                if any(x.startswith("http:") for x in registered):
                    self.assertIn("REDIRECT_LIST", {f["code"] for f in findings})
                self.assertNotIn("hide.example", json.dumps(report(self.config, findings)))
