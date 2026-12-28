"""Optional, credential-free HTTPS metadata discovery for an owned MCP service.

The original preflight.py remains entirely offline. This separate local CLI
requires explicit expected resource and issuer, never follows server-selected
destinations, and reports observed metadata only, not OAuth authorization.
"""
import argparse
import http.client
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

if __package__:
    from .preflight import MAX_BYTES, check, report, scope_list, unique_object
else:
    from preflight import MAX_BYTES, check, report, scope_list, unique_object

IO_TIMEOUT = 4
TOTAL_TIMEOUT = 24
MISSING = (404, 410)
URL_PATH = re.compile(r"/[A-Za-z0-9._~/-]*")
DNS_NAME = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
BLOCKED_V6 = tuple(ipaddress.ip_network(x) for x in (
    "::/96", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48",
    "2001::/23", "2002::/16", "fec0::/10",
))


class DiscoveryError(Exception):
    """Only fixed, non-sensitive identifiers may be surfaced."""


def public_url(value):
    """Narrow profile: ASCII HTTPS DNS hostname, port 443, plain safe path.

    No userinfo, query, fragment, IP literal, encoded path or dot-segment.
    The caller must independently know and authorize any supplied URL.
    """
    if not isinstance(value, str) or not 1 <= len(value) <= 2048 or not value.isascii():
        raise DiscoveryError("UNSAFE_URL")
    if any(ord(c) <= 32 or ord(c) == 127 for c in value) or any(c in value for c in "?#\\"):
        raise DiscoveryError("UNSAFE_URL")
    try:
        p = urlsplit(value)
        host = p.hostname or ""
        if (p.scheme != "https" or not DNS_NAME.fullmatch(host)
                or len(host) > 253 or p.port not in (None, 443)
                or p.netloc.lower() not in (host, host + ":443")
                or p.username is not None or p.password is not None):
            raise DiscoveryError("UNSAFE_URL")
    except ValueError:
        raise DiscoveryError("UNSAFE_URL") from None
    if p.path and (not URL_PATH.fullmatch(p.path) or "//" in p.path
                   or any(segment in (".", "..") for segment in p.path.split("/"))):
        raise DiscoveryError("UNSAFE_URL")
    return p


def safe_ip(address):
    if (not address.is_global or address.is_multicast or address.is_reserved
            or address.is_loopback or address.is_link_local or address.is_unspecified):
        return False
    if isinstance(address, ipaddress.IPv6Address):
        return not any(address in network for network in BLOCKED_V6)
    return True


def approved_addresses(host):
    """Reject mixed DNS answer sets; pin the selected socket address, not hostname."""
    try:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        if not records or len(records) > 32:
            raise DiscoveryError("DNS_UNSAFE")
        for family, kind, proto, _, sockaddr in records:
            if (family not in (socket.AF_INET, socket.AF_INET6)
                    or sockaddr[1] != 443
                    or not safe_ip(ipaddress.ip_address(sockaddr[0]))
                    or (family == socket.AF_INET6 and sockaddr[3] != 0)):
                raise DiscoveryError("DNS_UNSAFE")
        return records
    except (OSError, ValueError, IndexError):
        raise DiscoveryError("DNS_FAILED") from None


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, records):
        super().__init__(host, port=443, timeout=IO_TIMEOUT, context=ssl.create_default_context())
        self.records = records

    def connect(self):
        # Do not let HTTPConnection resolve the hostname a second time.
        # Do not use environment HTTP proxies, cookies or credential stores.
        family, kind, proto, _, sockaddr = self.records[0]
        sock = socket.socket(family, kind, proto)
        try:
            sock.settimeout(IO_TIMEOUT)
            sock.connect(sockaddr)
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def reject_constant(value):
    raise ValueError("not JSON")


def fetch_json(url):
    p = public_url(url)
    conn = PinnedHTTPS(p.hostname, approved_addresses(p.hostname))
    try:
        conn.request("GET", p.path or "/", headers={
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "Connection": "close",
            "User-Agent": "mcp-oauth-preflight-discovery/1",
        })
        with conn.getresponse() as response:
            status = response.status
            if status in MISSING:
                return status, None
            if 300 <= status <= 399:
                raise DiscoveryError("REDIRECT_REFUSED")
            if status != 200:
                raise DiscoveryError("HTTP_NOT_OK")
            if response.headers.get_content_type() != "application/json":
                raise DiscoveryError("CONTENT_TYPE")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise DiscoveryError("CONTENT_ENCODING")
            sizes = response.headers.get_all("Content-Length", [])
            if len(sizes) > 1 or (sizes and (not sizes[0].isdigit()
                    or len(sizes[0]) > 10 or int(sizes[0]) > MAX_BYTES)):
                raise DiscoveryError("BODY_LIMIT")
            data = response.read(MAX_BYTES + 1)
            if len(data) > MAX_BYTES:
                raise DiscoveryError("BODY_LIMIT")
            try:
                doc = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=reject_constant)
                if not isinstance(doc, dict):
                    raise ValueError("object required")
            except (UnicodeError, ValueError, RecursionError):
                raise DiscoveryError("INVALID_JSON") from None
            return status, doc
    except (OSError, http.client.HTTPException, UnicodeError, ValueError):
        raise DiscoveryError("TRANSPORT_FAILED") from None
    finally:
        conn.close()


def origin(parts):
    return "https://" + parts.netloc


def resource_candidates(resource):
    p = public_url(resource)
    root = origin(p) + "/.well-known/oauth-protected-resource"
    if p.path not in ("", "/"):
        return [("resource_path", root + p.path), ("resource_root", root)]
    return [("resource_root", root)]


def issuer_candidates(issuer):
    p = public_url(issuer)
    root = origin(p)
    path = p.path if p.path not in ("", "/") else ""
    candidates = [
        ("issuer_rfc8414", root + "/.well-known/oauth-authorization-server" + path),
        ("issuer_oidc_insert", root + "/.well-known/openid-configuration" + path),
    ]
    if path:
        candidates.append(("issuer_oidc_append", root + path.rstrip("/") + "/.well-known/openid-configuration"))
    return candidates


def result(status, code=None, *, attempts=None, findings=None, config=None):
    if code:
        findings = [{"level": "error", "code": code, "message": "Discovery stopped; see the documented code."}]
    data = report(config, findings or [], metadata_complete=config is not None)
    data.update({"status": status, "attempts": attempts or []})
    if status == "discovery_incomplete":
        data["evidence"]["metadata"] = {"status": "UNVERIFIED", "reason": "DISCOVERY_INCOMPLETE"}
    return data


def collect(resource, issuer, *, resource_metadata_url=None, required_scopes=None,
            registration_mode="unspecified", strict=False, fetch=fetch_json):
    attempts = []
    def first(candidates):
        for source, url in candidates:
            try:
                status, doc = fetch(url)
            except DiscoveryError as exc:
                attempts.append({"source": source, "outcome": str(exc)})
                raise
            attempts.append({"source": source, "http_status": status})
            if status == 200 and isinstance(doc, dict):
                return doc
            if status not in MISSING:
                raise DiscoveryError("INVALID_RESPONSE")
        raise DiscoveryError("METADATA_NOT_FOUND")
    try:
        rp = public_url(resource)
        public_url(issuer)
        # The supplied expected issuer is the only authorized AS destination.
        # Check both caller inputs before making any network request.
        candidates = resource_candidates(resource)
        if resource_metadata_url is not None:
            mp = public_url(resource_metadata_url)
            if mp.hostname != rp.hostname:
                raise DiscoveryError("CROSS_ORIGIN_POINTER")
            if (mp.path or "/") == (rp.path or "/"):
                raise DiscoveryError("PROTECTED_ENDPOINT_REFUSED")
            candidates = [("explicit_resource_metadata", resource_metadata_url)]
        if not scope_list([] if required_scopes is None else required_scopes) or registration_mode not in ("unspecified", "preregistered", "dcr", "cimd"):
            raise DiscoveryError("INVALID_OPTIONS")
        prm = first(candidates)
        if prm.get("resource") != resource:
            return 1, result("fail", "RESOURCE_MISMATCH", attempts=attempts)
        servers = prm.get("authorization_servers")
        if not isinstance(servers, list) or not servers or not all(isinstance(s, str) for s in servers) or issuer not in servers:
            return 1, result("fail", "ISSUER_NOT_ADVERTISED", attempts=attempts)
        asm = first(issuer_candidates(issuer))
        if asm.get("issuer") != issuer:
            return 1, result("fail", "ISSUER_MISMATCH", attempts=attempts)
        config = {
            "resource": resource, "issuer": issuer,
            "protected_resource_metadata": prm,
            "authorization_server_metadata": asm,
            "required_scopes": required_scopes or [],
            "registration_mode": registration_mode,
        }
        findings = check(config)
        failed = any(f["level"] == "error" or strict for f in findings)
        return int(failed), result("fail" if failed else "pass", attempts=attempts, findings=findings, config=config)
    except DiscoveryError as exc:
        return 2, result("discovery_incomplete", str(exc), attempts=attempts)


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid options; no input values printed.\n")


def main(argv=None):
    parser = QuietParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--resource", required=True, help="Expected canonical HTTPS MCP resource")
    parser.add_argument("--issuer", required=True, help="Independently known expected HTTPS issuer")
    parser.add_argument("--authorized", action="store_true", help="Confirm authorization to retrieve metadata at both domains")
    parser.add_argument("--resource-metadata-url", help="Optional user-supplied same-origin metadata URL from WWW-Authenticate")
    parser.add_argument("--required-scope", action="append", default=[], help="Non-secret expected scope name; repeat as needed")
    parser.add_argument("--registration-mode", choices=("unspecified", "preregistered", "dcr", "cimd"), default="unspecified")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args(argv)
    if not args.authorized:
        print(json.dumps(result("discovery_incomplete", "AUTHORIZATION_REQUIRED"), indent=2))
        return 2
    # A process wall-clock watchdog bounds DNS and slow trickle reads as well
    # as nominal socket timeouts. The worker's inputs contain no credentials.
    try:
        run = subprocess.run(
            [sys.executable, "-B", "-I", "-c",
             "import sys; sys.path.insert(0, sys.argv[1]); from discover import worker; sys.exit(worker())",
             str(Path(__file__).resolve().parent)],
            input=json.dumps({
                "resource": args.resource, "issuer": args.issuer,
                "resource_metadata_url": args.resource_metadata_url,
                "required_scopes": args.required_scope, "registration_mode": args.registration_mode,
                "strict": args.strict,
            }), capture_output=True, text=True, timeout=TOTAL_TIMEOUT, check=False)
        report = json.loads(run.stdout)
        if run.returncode not in (0, 1, 2) or not isinstance(report, dict):
            raise ValueError("invalid worker result")
        print(json.dumps(report, indent=2))
        return run.returncode
    except subprocess.TimeoutExpired:
        print(json.dumps(result("discovery_incomplete", "TOTAL_TIMEOUT"), indent=2))
        return 2
    except (OSError, ValueError, UnicodeError):
        print(json.dumps(result("discovery_incomplete", "WORKER_FAILED"), indent=2))
        return 2


def worker():
    options = json.loads(sys.stdin.read())
    code, report = collect(**options)
    print(json.dumps(report, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
