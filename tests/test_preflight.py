import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import preflight


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads(Path("examples/valid.json").read_text())
        self.prm = self.config["protected_resource_metadata"]
        self.asm = self.config["authorization_server_metadata"]

    def codes(self):
        return {x["code"] for x in preflight.check(self.config)}

    def test_valid(self):
        self.assertEqual(self.codes(), set())

    def test_resource_exact(self):
        self.prm["resource"] += "/"
        self.assertIn("RESOURCE_MISMATCH", self.codes())

    def test_issuer_exact(self):
        self.asm["issuer"] += "/"
        self.assertIn("ISSUER_MISMATCH", self.codes())

    def test_no_issuer(self):
        self.prm["authorization_servers"] = []
        self.assertTrue({"AUTH_SERVERS", "ISSUER_NOT_ADVERTISED"} <= self.codes())

    def test_external_issuer(self):
        self.prm["authorization_servers"] = ["https://other.example"]
        self.assertIn("ISSUER_NOT_ADVERTISED", self.codes())

    def test_multiple_issuers(self):
        self.prm["authorization_servers"].append("https://other.example")
        self.assertEqual(self.codes(), set())

    def test_pkce(self):
        self.asm["code_challenge_methods_supported"] = ["plain"]
        self.assertIn("PKCE_S256", self.codes())

    def test_missing_pkce(self):
        del self.asm["code_challenge_methods_supported"]
        self.assertIn("PKCE_S256", self.codes())

    def test_response_type(self):
        self.asm["response_types_supported"] = ["token"]
        self.assertIn("AUTH_CODE", self.codes())

    def test_grants(self):
        self.asm["grant_types_supported"] = ["client_credentials"]
        self.assertIn("CODE_GRANT", self.codes())

    def test_grants_optional(self):
        del self.asm["grant_types_supported"]
        self.assertEqual(self.codes(), set())

    def test_endpoint_url(self):
        for value in ["http://auth.example/token", "https://u:p@auth.example/token",
                      "https://auth.example:99999/token", "https://auth.example/#a",
                      "https://auth.example/\n", "https://[broken", 42]:
            with self.subTest(value=value):
                self.asm["token_endpoint"] = value
                self.assertIn("TOKEN_ENDPOINT", self.codes())

    def test_dcr_required_only_when_selected(self):
        del self.asm["registration_endpoint"]
        self.assertIn("DCR_ENDPOINT", self.codes())
        self.config["registration_mode"] = "preregistered"
        self.assertNotIn("DCR_ENDPOINT", self.codes())

    def test_cimd(self):
        self.config["registration_mode"] = "cimd"
        self.assertIn("CIMD_SUPPORT", self.codes())
        self.asm["client_id_metadata_document_supported"] = True
        self.assertNotIn("CIMD_SUPPORT", self.codes())

    def test_scope_warning(self):
        self.config["required_scopes"] = ["write"]
        self.assertTrue({"RESOURCE_SCOPE_GAP", "AS_SCOPE_GAP"} <= self.codes())
        self.assertTrue(all(x["level"] == "warning" for x in preflight.check(self.config)))

    def test_scope_optional(self):
        del self.prm["scopes_supported"]
        del self.asm["scopes_supported"]
        self.assertEqual(self.codes(), set())

    def test_redirect_exact(self):
        self.config["redirect_uri"] += "?x=1"
        self.assertIn("REDIRECT_MISMATCH", self.codes())

    def test_redirect_optional(self):
        del self.config["redirect_uri"]
        del self.config["registered_redirect_uris"]
        self.assertEqual(self.codes(), set())

    def test_bad_objects(self):
        self.config["protected_resource_metadata"] = []
        self.assertIn("METADATA_OBJECTS", self.codes())

    def cli(self, raw, *args):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "metadata.json"
            p.write_text(raw)
            return subprocess.run([sys.executable, "preflight.py", str(p), *args],
                                  capture_output=True, text=True)

    def test_cli_exit(self):
        self.assertEqual(self.cli(json.dumps(self.config)).returncode, 0)
        self.asm["issuer"] = "https://different.example"
        self.assertEqual(self.cli(json.dumps(self.config)).returncode, 1)

    def test_strict_warning(self):
        self.config["required_scopes"] = ["write"]
        self.assertEqual(self.cli(json.dumps(self.config)).returncode, 0)
        self.assertEqual(self.cli(json.dumps(self.config), "--strict").returncode, 1)

    def test_duplicate_json(self):
        self.assertEqual(self.cli('{"x":1,"x":2}').returncode, 2)

    def test_invalid_json(self):
        self.assertEqual(self.cli("not json").returncode, 2)

    def test_no_values_echoed(self):
        self.asm["token_endpoint"] = "https://secret-user:secret-pass@auth.example/token"
        result = self.cli(json.dumps(self.config))
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("secret-user", result.stdout + result.stderr)
        self.assertNotIn("secret-pass", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
