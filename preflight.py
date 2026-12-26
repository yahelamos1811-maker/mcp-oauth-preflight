"""Offline checks of explicitly supplied MCP OAuth discovery metadata."""
import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 1_000_000


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def load(path):
    with Path(path).open("rb") as f:
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("too large")
    return json.loads(raw, object_pairs_hook=unique_object)


def https_url(value, *, no_query=False):
    if not isinstance(value, str) or not value or any(
        ord(c) <= 32 or ord(c) == 127 or c == "\\" for c in value
    ):
        return False
    try:
        p = urlsplit(value)
        return (p.scheme == "https" and bool(p.hostname)
                and p.username is None and p.password is None
                and "#" not in value and (not no_query or "?" not in value)
                and (p.port is None or 0 < p.port <= 65535))
    except ValueError:
        return False


def strings(value):
    return isinstance(value, list) and all(isinstance(x, str) and x for x in value)


def scope_list(value):
    """RFC 6749 scope tokens, supplied as a list rather than a URL or token."""
    return strings(value) and all(
        all(33 <= ord(c) <= 126 and c not in '"\\' for c in token)
        for token in value
    )


def check(config):
    findings = []

    def require(condition, code, message):
        if not condition:
            findings.append({"level": "error", "code": code, "message": message})

    def warn(condition, code, message):
        if not condition:
            findings.append({"level": "warning", "code": code, "message": message})

    if not isinstance(config, dict):
        require(False, "INPUT_OBJECT", "Input must be a JSON object.")
        return findings
    resource = config.get("resource")
    issuer = config.get("issuer")
    prm = config.get("protected_resource_metadata")
    asm = config.get("authorization_server_metadata")
    require(https_url(resource), "RESOURCE_URL", "Expected resource must be an HTTPS URL without credentials or fragment.")
    require(https_url(issuer, no_query=True), "ISSUER_URL", "Expected issuer must be an HTTPS URL without credentials, query or fragment.")
    if not isinstance(prm, dict) or not isinstance(asm, dict):
        require(False, "METADATA_OBJECTS", "Both metadata objects are required.")
        return findings
    require(prm.get("resource") == resource and isinstance(resource, str),
            "RESOURCE_MISMATCH", "Protected resource identifier must match exactly.")
    servers = prm.get("authorization_servers")
    require(strings(servers) and bool(servers) and all(https_url(x, no_query=True) for x in servers),
            "AUTH_SERVERS", "Protected resource must advertise one or more HTTPS issuer identifiers.")
    require(strings(servers) and issuer in servers, "ISSUER_NOT_ADVERTISED",
            "Selected issuer is not listed by the protected resource.")
    require(asm.get("issuer") == issuer and isinstance(issuer, str),
            "ISSUER_MISMATCH", "Authorization server issuer must match exactly.")
    for field, code in [("authorization_endpoint", "AUTH_ENDPOINT"), ("token_endpoint", "TOKEN_ENDPOINT")]:
        require(https_url(asm.get(field)), code, field + " must be an HTTPS URL without credentials or fragment.")
    responses = asm.get("response_types_supported")
    require(strings(responses) and "code" in responses, "AUTH_CODE", "Authorization code response type must be advertised.")
    grants = asm.get("grant_types_supported")
    if grants is not None:
        require(strings(grants) and "authorization_code" in grants, "CODE_GRANT", "Explicit grant types must include authorization_code.")
    methods = asm.get("code_challenge_methods_supported")
    require(strings(methods) and "S256" in methods, "PKCE_S256", "PKCE S256 must be advertised for this preflight profile.")
    mode = config.get("registration_mode", "unspecified")
    require(mode in ("unspecified", "preregistered", "dcr", "cimd"), "REGISTRATION_MODE", "Unknown registration mode.")
    if mode == "dcr":
        require(https_url(asm.get("registration_endpoint")), "DCR_ENDPOINT", "Selected DCR mode requires an advertised HTTPS registration endpoint.")
    elif mode == "cimd":
        require(asm.get("client_id_metadata_document_supported") is True, "CIMD_SUPPORT", "Selected CIMD mode requires advertised support.")
    scopes = config.get("required_scopes", [])
    require(scope_list(scopes), "SCOPE_INPUT", "Required scopes must be a list of valid OAuth scope tokens.")
    # Omitted observations are unknown, not empty. Never infer a grant from
    # discovery metadata, or a denied permission from omitted token scope.
    requested = config.get("requested_scopes")
    granted = config.get("granted_scopes")
    if "requested_scopes" in config:
        require(scope_list(requested), "REQUEST_SCOPE_FORMAT",
                "Observed requested scopes must be a list of valid OAuth scope tokens.")
    if "granted_scopes" in config:
        require(scope_list(granted), "GRANT_SCOPE_FORMAT",
                "Observed granted scopes must be a list of valid OAuth scope tokens.")
    for doc, prefix in [(prm, "RESOURCE"), (asm, "AS")]:
        advertised = doc.get("scopes_supported")
        if advertised is not None:
            require(scope_list(advertised), prefix + "_SCOPE_FORMAT", "Advertised scopes must be a list of valid OAuth scope tokens.")
            if scope_list(scopes) and scope_list(advertised):
                warn(set(scopes).issubset(advertised), prefix + "_SCOPE_GAP",
                     "Some required scopes are absent from advertised scopes; confirm actual scope policy.")
            if scope_list(requested) and scope_list(advertised):
                warn(set(requested).issubset(advertised), prefix + "_REQUEST_SCOPE_GAP",
                     "Some observed requested scopes are absent from advertised scopes; confirm actual scope policy.")
    if scope_list(scopes) and scope_list(requested):
        require(set(scopes).issubset(requested), "REQUEST_SCOPE_GAP",
                "Required scopes are missing from the observed authorization request; check client scope configuration.")
    if scope_list(scopes) and scope_list(granted):
        require(set(scopes).issubset(granted), "GRANT_SCOPE_GAP",
                "Required scopes are missing from the observed grant; required functionality is not established.")
    if scope_list(requested) and scope_list(granted):
        warn(set(requested).issubset(granted), "GRANT_SCOPE_REDUCED",
             "The observed grant omits some requested scopes; verify consent and server policy.")
        warn(set(granted).issubset(requested), "GRANT_SCOPE_EXTRA",
             "The observed grant includes scopes not in the observed request; review effective privilege and explicit defaults.")
    if "redirect_uri" in config or "registered_redirect_uris" in config:
        redirect = config.get("redirect_uri")
        registered = config.get("registered_redirect_uris")
        require(https_url(redirect), "REDIRECT_URL", "This HTTPS-only profile requires a valid HTTPS callback URI.")
        require(strings(registered) and all(https_url(x) for x in registered),
                "REDIRECT_LIST", "Registered callback list must contain HTTPS URLs.")
        require(strings(registered) and redirect in registered, "REDIRECT_MISMATCH", "Callback must match a registered URI exactly.")
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", help="Path to a JSON file containing public metadata only")
    parser.add_argument("--strict", action="store_true", help="Fail on warnings too")
    args = parser.parse_args(argv)
    try:
        findings = check(load(args.config))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps({"status": "invalid_input", "findings": [{"code": "INPUT", "message": "Cannot read bounded, valid JSON."}]}))
        return 2
    blocked = any(x["level"] == "error" or args.strict for x in findings)
    print(json.dumps({"status": "fail" if blocked else "pass", "findings": findings}, indent=2))
    return int(blocked)


if __name__ == "__main__":
    sys.exit(main())
