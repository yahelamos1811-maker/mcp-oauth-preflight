"""Additive evidence and credential-free HTTP diagnostic regressions."""
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

import discover
import preflight


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads(Path("examples/valid.json").read_text())

    def report(self, strict=False):
        return preflight.report(self.config, preflight.check(self.config), strict=strict)

    def evidence(self, field, status, reason=None):
        obj = self.report()["evidence"][field]
        self.assertEqual(obj["status"], status)
        if reason:
            self.assertEqual(obj["reason"], reason)

    def codes(self):
        return {f["code"] for f in self.report()["findings"]}

    def test_clean_metadata_explicitly_not_grant(self):
        report = self.report(strict=True)
        self.assertEqual((report["status"], report["findings"]), ("pass", []))
        self.evidence("metadata", "PASS")
        self.evidence("requested_scopes", "UNVERIFIED", "OBSERVATION_MISSING")
        self.evidence("granted_scopes", "UNVERIFIED", "OBSERVATION_MISSING")
        self.evidence("oauth_end_to_end", "UNVERIFIED")
        self.assertIn("GRANT_UNVERIFIED", {r["code"] for r in report["recommendations"]})

    def test_empty_grant_is_not_missing(self):
        self.config["granted_scopes"] = []
        self.evidence("granted_scopes", "FAIL", "GRANT_SCOPE_GAP")
        self.assertEqual(self.report()["status"], "fail")

    def test_null_grant_is_invalid(self):
        self.config["granted_scopes"] = None
        self.evidence("granted_scopes", "FAIL", "OBSERVATION_INVALID")

    def test_independent_grant_observed(self):
        self.config["granted_scopes"] = ["read"]
        self.evidence("granted_scopes", "PASS")
        self.evidence("requested_scopes", "UNVERIFIED")
        self.evidence("oauth_end_to_end", "UNVERIFIED")

    def test_partial_grant_fails_required_scope_comparison(self):
        self.config["required_scopes"] = ["read", "edit"]
        self.config["requested_scopes"] = ["read", "edit"]
        self.config["granted_scopes"] = ["read"]
        self.evidence("requested_scopes", "PASS")
        self.evidence("granted_scopes", "FAIL")
        self.assertIn("reconnect", next(r["action"] for r in self.report()["recommendations"] if r["code"] == "GRANT_SCOPE_GAP"))

    def test_no_required_scope_goal_is_not_verified(self):
        self.config.pop("required_scopes")
        self.config["granted_scopes"] = []
        self.evidence("granted_scopes", "UNVERIFIED", "REQUIRED_SCOPES_UNSPECIFIED")

    def test_missing_advertisements_are_information_only(self):
        for field in ("protected_resource_metadata", "authorization_server_metadata"):
            self.config[field].pop("scopes_supported")
        self.evidence("resource_scope_advertisement", "UNVERIFIED")
        self.evidence("authorization_server_scope_advertisement", "UNVERIFIED")
        self.assertEqual(self.report(strict=True)["status"], "pass")
        self.assertEqual(self.codes(), set())
        self.assertIn("ADVERTISEMENT_UNVERIFIED", {r["code"] for r in self.report()["recommendations"]})

    def test_advertised_gap_not_proof_of_denial(self):
        self.config["protected_resource_metadata"]["scopes_supported"] = []
        self.evidence("resource_scope_advertisement", "UNVERIFIED", "ADVERTISEMENT_GAP_NOT_PROOF_OF_DENIAL")
        self.assertEqual(self.report()["status"], "pass")
        self.assertEqual(self.report(strict=True)["status"], "fail")

    def test_metadata_failure_independent_of_grant(self):
        self.config["granted_scopes"] = ["read"]
        self.config["authorization_server_metadata"]["issuer"] += "/"
        self.evidence("metadata", "FAIL")
        self.evidence("granted_scopes", "PASS")
        self.evidence("oauth_end_to_end", "UNVERIFIED")

    def test_initial_401_expected_bearer_challenge(self):
        self.config["http_observation"] = {
            "status": 401, "authorization_sent": False,
            "www_authenticate": {"bearer": True, "resource_metadata_present": False}}
        self.evidence("http_observation", "PASS", "EXPECTED_UNAUTHENTICATED_BEARER_CHALLENGE_ONLY")
        self.evidence("oauth_end_to_end", "UNVERIFIED")
        self.assertEqual(self.report(strict=True)["status"], "pass")

    def test_401_explicitly_missing_bearer(self):
        self.config["http_observation"] = {"status": 401, "authorization_sent": False,
                                           "www_authenticate": {"bearer": False}}
        self.evidence("http_observation", "FAIL")
        self.assertIn("HTTP_401_BEARER_MISSING", self.codes())

    def test_401_unknown_context_is_unverified(self):
        self.config["http_observation"] = {"status": 401}
        self.evidence("http_observation", "UNVERIFIED")
        self.assertEqual(self.codes(), set())

    def test_401_invalid_token_does_not_infer_expiry(self):
        self.config["http_observation"] = {"status": 401, "authorization_sent": True,
                                           "www_authenticate": {"bearer": True, "error": "invalid_token"}}
        self.evidence("http_observation", "FAIL")
        self.assertEqual(self.codes(), {"HTTP_401_AUTH_REJECTED", "BEARER_INVALID_TOKEN"})

    def test_401_no_refresh_after_reported_expiry(self):
        self.config["http_observation"] = {
            "status": 401, "authorization_sent": True, "token_expired": True,
            "refresh_available": False, "www_authenticate": {"bearer": True, "error": "invalid_token"}}
        self.assertIn("TOKEN_EXPIRED_NO_REFRESH", self.codes())
        self.assertEqual(self.report()["status"], "fail")

    def test_refresh_failed_or_not_attempted(self):
        self.config["http_observation"] = {"status": 401, "authorization_sent": True,
                                           "token_expired": True, "refresh_available": True}
        for outcome, code in [("failed", "TOKEN_EXPIRED_REFRESH_FAILED"),
                              ("not_attempted", "TOKEN_EXPIRED_REFRESH_NOT_ATTEMPTED")]:
            with self.subTest(outcome=outcome):
                self.config["http_observation"]["refresh_outcome"] = outcome
                self.assertIn(code, self.codes())

    def test_403_scope_vs_generic_forbidden(self):
        self.config["http_observation"] = {"status": 403, "www_authenticate": {"bearer": True, "error": "insufficient_scope"}}
        self.assertEqual(self.codes(), {"HTTP_403_SCOPE_REJECTED"})
        self.config["http_observation"].pop("www_authenticate")
        self.assertEqual(self.codes(), {"HTTP_403_FORBIDDEN"})

    def test_200_is_not_end_to_end_proof(self):
        self.config["http_observation"] = {"status": 200, "authorization_sent": True}
        self.evidence("http_observation", "UNVERIFIED")
        self.evidence("oauth_end_to_end", "UNVERIFIED")

    def test_observation_format_rejects_raw_strings_and_secrets(self):
        for observation in [
            "SYNTHETIC-SECRET", {"status": True}, {"status": 700}, {"status": "401"},
            {"status": 401, "authorization_sent": "SYNTHETIC-SECRET"},
            {"status": 401, "access_token": "SYNTHETIC-SECRET"},
            {"status": 401, "www_authenticate": "Bearer SYNTHETIC-SECRET"},
            {"status": 401, "www_authenticate": {"bearer": True, "error_description": "SYNTHETIC-SECRET"}},
            {"status": 401, "www_authenticate": {"bearer": True, "error": "SYNTHETIC-SECRET"}},
            {"status": 401, "www_authenticate": {"error": "invalid_token"}},
            {"status": 401, "refresh_outcome": "SYNTHETIC-SECRET"},
            {"status": 401, "www_authenticate": {"resource_metadata_present": True}},
        ]:
            with self.subTest(observation=observation):
                self.config["http_observation"] = observation
                self.assertIn("HTTP_OBSERVATION_FORMAT", self.codes())
                self.evidence("http_observation", "FAIL")
                self.assertNotIn("SYNTHETIC-SECRET", json.dumps(self.report()))

    def test_contradictory_observations_fail_without_diagnosis(self):
        challenge = {"bearer": True}
        for observation in [
            {"status": 401, "authorization_sent": False, "token_expired": True,
             "www_authenticate": challenge},
            {"status": 401, "authorization_sent": False, "refresh_outcome": "succeeded",
             "www_authenticate": challenge},
            {"status": 401, "authorization_sent": False, "refresh_outcome": "failed",
             "www_authenticate": challenge},
            {"status": 401, "authorization_sent": False,
             "www_authenticate": {"bearer": True, "error": "invalid_token"}},
            {"status": 401, "authorization_sent": True, "token_expired": True,
             "refresh_available": False, "refresh_outcome": "succeeded"},
            {"status": 401, "authorization_sent": True, "token_expired": True,
             "refresh_available": False, "refresh_outcome": "failed"},
            {"status": 200, "authorization_sent": True,
             "www_authenticate": {"bearer": True, "error": "invalid_token"}},
        ]:
            with self.subTest(observation=observation):
                self.config["http_observation"] = observation
                self.assertEqual(self.codes(), {"HTTP_OBSERVATION_CONFLICT"})
                self.evidence("http_observation", "FAIL", "HTTP_OBSERVATION_CONFLICT")
                self.evidence("oauth_end_to_end", "UNVERIFIED")

    def test_expected_challenge_with_no_refresh_attempt(self):
        self.config["http_observation"] = {
            "status": 401, "authorization_sent": False,
            "www_authenticate": {"bearer": True},
            "refresh_available": False, "refresh_outcome": "not_attempted"}
        self.evidence("http_observation", "PASS")
        self.assertEqual(self.codes(), set())

    def test_cli_help_explains_safe_observations(self):
        result = subprocess.run([sys.executable, "preflight.py", "--help"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("redacted", result.stdout)
        self.assertIn("raw headers", result.stdout)

    def test_cli_text_and_json_keep_exit_parity_and_do_not_echo(self):
        self.config["required_scopes"] = ["SYNTHETIC-SCOPE"]
        self.config["granted_scopes"] = []
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.json"
            path.write_text(json.dumps(self.config))
            for output_format in ("text", "json"):
                with self.subTest(output_format=output_format):
                    result = subprocess.run([sys.executable, "preflight.py", str(path), "--format", output_format],
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("GRANT_SCOPE_GAP", result.stdout)
                    self.assertNotIn("SYNTHETIC-SCOPE", result.stdout + result.stderr)

    def test_discovery_evidence_is_not_grant_or_http_observation(self):
        prm = copy.deepcopy(self.config["protected_resource_metadata"])
        asm = copy.deepcopy(self.config["authorization_server_metadata"])
        fetch = Mock(side_effect=[(200, prm), (200, asm)])
        code, report = discover.collect(self.config["resource"], self.config["issuer"],
                                        required_scopes=["read"], fetch=fetch)
        self.assertEqual(code, 0)
        self.assertEqual(report["evidence"]["metadata"]["status"], "PASS")
        for field in ("granted_scopes", "http_observation", "oauth_end_to_end"):
            self.assertEqual(report["evidence"][field]["status"], "UNVERIFIED")
        self.assertEqual(fetch.call_count, 2)

    def test_discovery_incomplete_is_unverified(self):
        code, report = discover.collect("https://127.0.0.1/mcp", self.config["issuer"], fetch=Mock())
        self.assertEqual(code, 2)
        self.assertEqual(report["evidence"]["metadata"]["status"], "UNVERIFIED")
        self.assertEqual(report["evidence"]["granted_scopes"]["status"], "UNVERIFIED")


if __name__ == "__main__":
    unittest.main()
