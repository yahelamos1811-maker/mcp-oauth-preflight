"""Synthetic tests; all transport/DNS/worker dispatches are mocked."""
import contextlib
import io
import ipaddress
import json
import socket
import subprocess
import unittest
from email.message import Message
from unittest.mock import Mock, patch

import discover as d

RESOURCE = "https://resource.example/public/mcp"
ISSUER = "https://auth.example/tenant"
PRM = {"resource": RESOURCE, "authorization_servers": [ISSUER]}
ASM = {
    "issuer": ISSUER,
    "authorization_endpoint": ISSUER + "/authorize",
    "token_endpoint": ISSUER + "/token",
    "response_types_supported": ["code"],
    "code_challenge_methods_supported": ["S256"],
}
RPATH = "https://resource.example/.well-known/oauth-protected-resource/public/mcp"
RROOT = "https://resource.example/.well-known/oauth-protected-resource"
ASPATH = "https://auth.example/.well-known/oauth-authorization-server/tenant"
OIDC_INS = "https://auth.example/.well-known/openid-configuration/tenant"
OIDC_APP = "https://auth.example/tenant/.well-known/openid-configuration"
PUBLIC = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443))


class DiscoveryTests(unittest.TestCase):
    def test_path_success(self):
        fetch = Mock(side_effect=[(200, PRM), (200, ASM)])
        exit_code, report = d.collect(RESOURCE, ISSUER, fetch=fetch)
        self.assertEqual((exit_code, report["status"]), (0, "pass"))
        self.assertEqual([call.args[0] for call in fetch.call_args_list], [RPATH, ASPATH])

    def test_fallback_order(self):
        fetch = Mock(side_effect=[(404, None), (200, PRM), (404, None), (410, None), (200, ASM)])
        code, report = d.collect(RESOURCE, ISSUER, fetch=fetch)
        self.assertEqual(code, 0)
        self.assertEqual([call.args[0] for call in fetch.call_args_list],
                         [RPATH, RROOT, ASPATH, OIDC_INS, OIDC_APP])
        self.assertEqual(len(report["attempts"]), 5)

    def test_root_paths(self):
        self.assertEqual(d.resource_candidates("https://resource.example/"), [("resource_root", RROOT)])
        self.assertEqual([u for _, u in d.issuer_candidates("https://auth.example")], [
            "https://auth.example/.well-known/oauth-authorization-server",
            "https://auth.example/.well-known/openid-configuration"])
        self.assertEqual(d.issuer_candidates(ISSUER + "/")[-1][1], OIDC_APP)

    def test_resource_pointer(self):
        pointer = "https://resource.example/custom-metadata"
        fetch = Mock(side_effect=[(200, PRM), (200, ASM)])
        code, report = d.collect(RESOURCE, ISSUER, resource_metadata_url=pointer, fetch=fetch)
        self.assertEqual(code, 0)
        self.assertEqual(fetch.call_args_list[0].args[0], pointer)

    def test_cross_origin_pointer_refused(self):
        fetch = Mock()
        code, report = d.collect(RESOURCE, ISSUER, resource_metadata_url="https://other.example/meta", fetch=fetch)
        self.assertEqual(code, 2)
        self.assertEqual(report["findings"][0]["code"], "CROSS_ORIGIN_POINTER")
        fetch.assert_not_called()

    def test_pointer_cannot_equal_resource(self):
        fetch = Mock()
        code, report = d.collect(RESOURCE, ISSUER, resource_metadata_url=RESOURCE, fetch=fetch)
        self.assertEqual((code, report["findings"][0]["code"]), (2, "PROTECTED_ENDPOINT_REFUSED"))
        fetch.assert_not_called()

    def test_mismatch_stops_before_issuer(self):
        fetch = Mock(return_value=(200, {**PRM, "resource": "https://other.example/mcp"}))
        code, report = d.collect(RESOURCE, ISSUER, fetch=fetch)
        self.assertEqual((code, report["findings"][0]["code"]), (1, "RESOURCE_MISMATCH"))
        self.assertEqual(fetch.call_count, 1)

    def test_not_advertised_stops_before_issuer(self):
        fetch = Mock(return_value=(200, {"resource": RESOURCE, "authorization_servers": ["https://evil.example"]}))
        code, report = d.collect(RESOURCE, ISSUER, fetch=fetch)
        self.assertEqual((code, report["findings"][0]["code"]), (1, "ISSUER_NOT_ADVERTISED"))
        self.assertEqual(fetch.call_count, 1)

    def test_multiple_issuers_never_follow_discovered(self):
        fetch = Mock(side_effect=[(200, {**PRM, "authorization_servers": ["https://evil.example", ISSUER]}), (200, ASM)])
        code, report = d.collect(RESOURCE, ISSUER, fetch=fetch)
        self.assertEqual(code, 0)
        self.assertEqual([call.args[0] for call in fetch.call_args_list], [RPATH, ASPATH])

    def test_issuer_mismatch_fails_without_retry(self):
        fetch = Mock(side_effect=[(200, PRM), (200, {**ASM, "issuer": "https://other.example"})])
        code, report = d.collect(RESOURCE, ISSUER, fetch=fetch)
        self.assertEqual((code, report["findings"][0]["code"]), (1, "ISSUER_MISMATCH"))
        self.assertEqual(fetch.call_count, 2)

    def test_missing_metadata_not_failure_diagnosis(self):
        fetch = Mock(return_value=(404, None))
        code, report = d.collect(RESOURCE, ISSUER, fetch=fetch)
        self.assertEqual((code, report["status"], report["findings"][0]["code"]),
                         (2, "discovery_incomplete", "METADATA_NOT_FOUND"))
        self.assertEqual(fetch.call_count, 2)

    def test_redirect_never_followed_or_fallback(self):
        fetch = Mock(side_effect=d.DiscoveryError("REDIRECT_REFUSED"))
        code, report = d.collect(RESOURCE, ISSUER, fetch=fetch)
        self.assertEqual(code, 2)
        self.assertEqual(fetch.call_count, 1)

    def test_metadata_checks_reuse_offline_checker(self):
        fetch = Mock(side_effect=[(200, PRM), (200, {**ASM, "code_challenge_methods_supported": ["plain"]})])
        code, report = d.collect(RESOURCE, ISSUER, fetch=fetch)
        self.assertEqual(code, 1)
        self.assertIn("PKCE_S256", [f["code"] for f in report["findings"]])

    def test_scope_unknown_not_inferred(self):
        fetch = Mock(side_effect=[(200, PRM), (200, ASM)])
        code, report = d.collect(RESOURCE, ISSUER, required_scopes=["journal:edit"], fetch=fetch)
        self.assertEqual(code, 0)
        self.assertEqual(report["findings"], [])

    def test_strict_warning(self):
        fetch = Mock(side_effect=[(200, {**PRM, "scopes_supported": ["journal:read"]}), (200, ASM)])
        code, report = d.collect(RESOURCE, ISSUER, required_scopes=["journal:edit"], strict=True, fetch=fetch)
        self.assertEqual(code, 1)
        self.assertIn("RESOURCE_SCOPE_GAP", [f["code"] for f in report["findings"]])

    def test_redacted_report(self):
        secret_marker = "must-not-echo-synthetic"
        fetch = Mock(side_effect=[(200, PRM), (200, {**ASM, "token_endpoint": secret_marker})])
        code, report = d.collect(RESOURCE, ISSUER, fetch=fetch)
        self.assertEqual(code, 1)
        self.assertNotIn(secret_marker, json.dumps(report))
        self.assertNotIn(RESOURCE, json.dumps(report))


class SecurityTests(unittest.TestCase):
    def test_invalid_urls_rejected_without_transport(self):
        bad = ["http://a.example/path", "https://localhost/path", "https://127.0.0.1/path",
               "https://[::1]/path", "https://user:pass@a.example/path",
               "https://a.example/path?token=secret", "https://a.example/path#fragment",
               "https://a.example:8443/path", "https://a.example/a/../b", "https://a.example/a/%2e%2e/b",
               "https://a.example//path", "https://a.example/\npath", "https://a.example\\path"]
        for url in bad:
            with self.subTest(url=url):
                fetch = Mock()
                code, report = d.collect(url, ISSUER, fetch=fetch)
                self.assertEqual((code, report["findings"][0]["code"]), (2, "UNSAFE_URL"))
                fetch.assert_not_called()
        self.assertEqual(d.public_url("https://a.example:443/path").port, 443)

    def test_unsafe_issuer_rejected_before_resource(self):
        fetch = Mock()
        code, report = d.collect(RESOURCE, "https://127.0.0.1", fetch=fetch)
        self.assertEqual(code, 2)
        fetch.assert_not_called()

    def test_private_special_addresses(self):
        for addr in ["127.0.0.1","169.254.169.254","10.0.0.1","100.64.0.1","0.0.0.0",
                     "192.0.2.1","224.0.0.1","240.0.0.1","::1","fe80::1","fc00::1",
                     "::ffff:8.8.8.8","64:ff9b::808:808","2002:808:808::","ff02::1","fec0::1"]:
            with self.subTest(addr=addr):
                self.assertFalse(d.safe_ip(ipaddress.ip_address(addr)))
        self.assertTrue(d.safe_ip(ipaddress.ip_address("8.8.8.8")))
        self.assertTrue(d.safe_ip(ipaddress.ip_address("2606:4700:4700::1111")))

    @patch("discover.socket.getaddrinfo")
    def test_mixed_dns_refused(self, lookup):
        lookup.return_value = [PUBLIC, (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 443))]
        with self.assertRaisesRegex(d.DiscoveryError, "DNS_UNSAFE"):
            d.approved_addresses("resource.example")

    @patch("discover.socket.getaddrinfo")
    def test_public_dns_pinned(self, lookup):
        lookup.return_value = [PUBLIC]
        self.assertEqual(d.approved_addresses("resource.example"), [PUBLIC])
        lookup.assert_called_once_with("resource.example", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)

    @patch("discover.socket.socket")
    @patch("discover.socket.getaddrinfo")
    def test_pinned_connect_only_exact_address(self, lookup, socket_ctor):
        conn = d.PinnedHTTPS("resource.example", [PUBLIC])
        conn._context = Mock()
        conn.connect()
        lookup.assert_not_called()
        socket_ctor.return_value.connect.assert_called_once_with(("8.8.8.8", 443))
        conn._context.wrap_socket.assert_called_once_with(socket_ctor.return_value, server_hostname="resource.example")

    def fake_response(self, status=200, body=b'{"valid":true}', headers=None):
        conn = Mock()
        response = Mock()
        response.status = status
        response.headers = Message()
        for key, value in (headers if headers is not None else [("Content-Type", "application/json")]):
            response.headers[key] = value
        response.read.side_effect = io.BytesIO(body).read
        conn.getresponse.return_value.__enter__ = Mock(return_value=response)
        conn.getresponse.return_value.__exit__ = Mock(return_value=False)
        return conn, response

    def fetch_mock(self, status=200, body=b'{"valid":true}', headers=None):
        conn, response = self.fake_response(status, body, headers)
        with patch("discover.approved_addresses", return_value=[PUBLIC]), patch("discover.PinnedHTTPS", return_value=conn):
            result = d.fetch_json(RPATH)
        return result, conn, response

    def test_transport_get_only_no_credentials(self):
        (status, value), conn, response = self.fetch_mock()
        self.assertEqual((status, value), (200, {"valid": True}))
        conn.request.assert_called_once()
        args, kwargs = conn.request.call_args
        self.assertEqual(args, ("GET", "/.well-known/oauth-protected-resource/public/mcp"))
        self.assertNotIn("Authorization", kwargs["headers"])
        self.assertNotIn("Cookie", kwargs["headers"])
        self.assertNotIn("Proxy-Authorization", kwargs["headers"])
        response.read.assert_called_once_with(d.MAX_BYTES + 1)
        conn.close.assert_called_once()

    def test_transport_redirect_refused(self):
        with self.assertRaisesRegex(d.DiscoveryError, "REDIRECT_REFUSED"):
            self.fetch_mock(302, headers=[("Location", "https://127.0.0.1/private")])

    def test_transport_error_status(self):
        with self.assertRaisesRegex(d.DiscoveryError, "HTTP_NOT_OK"):
            self.fetch_mock(401)

    def test_transport_missing(self):
        (status, value), conn, response = self.fetch_mock(404)
        self.assertEqual((status, value), (404, None))
        response.read.assert_not_called()

    def test_transport_content_type_and_encoding(self):
        with self.assertRaisesRegex(d.DiscoveryError, "CONTENT_TYPE"):
            self.fetch_mock(headers=[("Content-Type", "text/html")])
        with self.assertRaisesRegex(d.DiscoveryError, "CONTENT_ENCODING"):
            self.fetch_mock(headers=[("Content-Type", "application/json"), ("Content-Encoding", "gzip")])

    def test_transport_length_limit(self):
        headers = [("Content-Type", "application/json"), ("Content-Length", str(d.MAX_BYTES+1))]
        with self.assertRaisesRegex(d.DiscoveryError, "BODY_LIMIT"):
            self.fetch_mock(headers=headers)
        with self.assertRaisesRegex(d.DiscoveryError, "BODY_LIMIT"):
            self.fetch_mock(body=b"x"*(d.MAX_BYTES+1))

    def test_transport_duplicate_length(self):
        with self.assertRaisesRegex(d.DiscoveryError, "BODY_LIMIT"):
            self.fetch_mock(headers=[("Content-Type", "application/json"), ("Content-Length", "10"),
                                     ("Content-Length", "12")])

    def test_transport_invalid_json(self):
        for body in [b'[]', b'{"x":1,"x":2}', b'{"x":NaN}', b'\xff']:
            with self.subTest(body=body), self.assertRaisesRegex(d.DiscoveryError, "INVALID_JSON"):
                self.fetch_mock(body=body)

    @patch("discover.subprocess.run")
    def test_no_authorization_no_worker(self, run):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            code = d.main(["--resource", RESOURCE, "--issuer", ISSUER])
        self.assertEqual(code, 2)
        self.assertIn("AUTHORIZATION_REQUIRED", output.getvalue())
        run.assert_not_called()

    @patch("discover.subprocess.run")
    def test_authorized_flag_cannot_be_abbreviated(self, run):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            d.main(["--resource", RESOURCE, "--issuer", ISSUER, "--author"])
        self.assertEqual(cm.exception.code, 2)
        run.assert_not_called()

    @patch("discover.subprocess.run", side_effect=subprocess.TimeoutExpired("mock", 24))
    def test_watchdog(self, run):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            code = d.main(["--resource", RESOURCE, "--issuer", ISSUER, "--authorized"])
        self.assertEqual(code, 2)
        self.assertIn("TOTAL_TIMEOUT", output.getvalue())
        self.assertEqual(run.call_args.kwargs["timeout"], d.TOTAL_TIMEOUT)

    @patch("discover.subprocess.run")
    def test_worker_input_and_result(self, run):
        run.return_value = Mock(stdout=json.dumps(d.result("pass")), returncode=0)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            code = d.main(["--resource", RESOURCE, "--issuer", ISSUER, "--authorized"])
        self.assertEqual(code, 0)
        self.assertNotIn(RESOURCE, run.call_args.args[0])
        self.assertEqual(json.loads(run.call_args.kwargs["input"])["resource"], RESOURCE)
        self.assertEqual(json.loads(output.getvalue())["status"], "pass")


if __name__ == "__main__":
    unittest.main()
