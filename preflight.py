"""Offline checks of explicitly supplied MCP OAuth discovery metadata."""
import argparse
import json
import re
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


# Only explicitly reduced observations are accepted. A real header, response
# body, token, error_description, URI or arbitrary log is not an input format.
def http_findings(observation):
    findings = []

    def add(level, code, message):
        findings.append({"level": level, "code": code, "message": message})

    fields = {"status", "authorization_sent", "www_authenticate",
              "token_expired", "refresh_available", "refresh_outcome"}
    challenge_fields = {"bearer", "error", "resource_metadata_present"}
    if (not isinstance(observation, dict) or set(observation) - fields
            or type(observation.get("status")) is not int
            or not 100 <= observation["status"] <= 599
            or any(type(observation[key]) is not bool
                   for key in ("authorization_sent", "token_expired", "refresh_available")
                   if key in observation)
            or ("refresh_outcome" in observation
                and observation["refresh_outcome"] not in ("not_attempted", "succeeded", "failed"))):
        add("error", "HTTP_OBSERVATION_FORMAT", "Use only documented non-secret HTTP status, boolean and enum observations.")
        return findings
    challenge = observation.get("www_authenticate", {})
    if (not isinstance(challenge, dict) or set(challenge) - challenge_fields
            or any(type(challenge[key]) is not bool
                   for key in ("bearer", "resource_metadata_present") if key in challenge)
            or ("error" in challenge and (challenge.get("bearer") is not True
                or challenge["error"] not in ("invalid_request", "invalid_token", "insufficient_scope", "other")))
            or (challenge.get("resource_metadata_present") is True and challenge.get("bearer") is not True)):
        add("error", "HTTP_OBSERVATION_FORMAT", "Use only reduced Bearer challenge fields; do not supply raw headers.")
        return findings

    status = observation["status"]
    sent = observation.get("authorization_sent")
    error = challenge.get("error")
    # The observations must describe one response and its associated recovery
    # context. Contradictory data is not evidence of a particular OAuth failure.
    refresh_attempt_recorded = observation.get("refresh_outcome") in ("succeeded", "failed")
    if ((sent is False and (observation.get("token_expired") is True
                           or refresh_attempt_recorded or error == "invalid_token"))
            or (observation.get("refresh_available") is False and refresh_attempt_recorded)
            or (200 <= status < 300 and error is not None)):
        add("error", "HTTP_OBSERVATION_CONFLICT",
            "Reported HTTP/authentication/refresh observations conflict; no diagnosis can be established.")
        return findings
    if status == 401:
        if challenge.get("bearer") is False:
            add("error", "HTTP_401_BEARER_MISSING", "The reported 401 had no Bearer challenge.")
        if sent is True:
            add("error", "HTTP_401_AUTH_REJECTED", "The reported request sent authorization but received 401.")
        if error == "invalid_token":
            add("error", "BEARER_INVALID_TOKEN", "The reported Bearer error is invalid_token; expiry is only one possible cause.")
        elif error == "insufficient_scope":
            add("warning", "BEARER_SCOPE_STATUS_MISMATCH", "The reported insufficient_scope challenge used 401 rather than the expected 403.")
    elif status == 403:
        if error == "insufficient_scope":
            add("error", "HTTP_403_SCOPE_REJECTED", "The reported 403 challenge identifies insufficient_scope.")
        else:
            add("error", "HTTP_403_FORBIDDEN", "The reported request was forbidden; the precise policy reason is not established.")
    elif status == 400 and error == "invalid_request":
        add("error", "HTTP_400_INVALID_REQUEST", "The reported challenge identifies invalid_request.")

    # These are independent observations, not inferred from an invalid_token error.
    if status == 401 and sent is True and observation.get("token_expired") is True:
        if observation.get("refresh_available") is False:
            add("error", "TOKEN_EXPIRED_NO_REFRESH", "Expiry and no refresh capability were reported for the rejected request.")
        elif observation.get("refresh_outcome") == "failed":
            add("error", "TOKEN_EXPIRED_REFRESH_FAILED", "Expiry and a failed refresh were reported for the rejected request.")
        elif observation.get("refresh_outcome") == "not_attempted":
            add("warning", "TOKEN_EXPIRED_REFRESH_NOT_ATTEMPTED", "Expiry was reported; refresh had not been attempted.")
    return findings


# Messages are fixed and do not interpolate input values, including scope names.
REMEDIATION = {
    "RESOURCE_MISMATCH": "Compare canonical MCP resource identifiers exactly, including the path.",
    "ISSUER_MISMATCH": "Check the independently expected issuer and the exact issuer in authorization server metadata.",
    "ISSUER_NOT_ADVERTISED": "Check resource metadata for the independently expected issuer; do not select an unknown issuer.",
    "PKCE_S256": "Verify that the authorization server supports and advertises S256.",
    "DCR_ENDPOINT": "Check DCR registration metadata or use an intentionally pre-registered client.",
    "CIMD_SUPPORT": "Verify advertised Client ID Metadata Document support for the selected mode.",
    "REDIRECT_MISMATCH": "Compare the client callback and allowed callbacks character-for-character.",
    "REQUEST_SCOPE_GAP": "Update only necessary client scope configuration; explicitly re-authorize or reconnect, then inspect the new request.",
    "GRANT_SCOPE_GAP": "Verify consent and policy; if authorized, re-authorize or reconnect for only necessary scopes and verify the new grant.",
    "GRANT_SCOPE_REDUCED": "Confirm that the narrower grant is intended; do not assume every requested scope was approved.",
    "GRANT_SCOPE_EXTRA": "Review explicit defaults and remove unnecessary permissions where appropriate.",
    **{code: "Check documented scope policy; an absent advertisement does not establish denial."
       for code in ("RESOURCE_SCOPE_GAP", "AS_SCOPE_GAP", "RESOURCE_REQUEST_SCOPE_GAP", "AS_REQUEST_SCOPE_GAP")},
    "HTTP_401_BEARER_MISSING": "Inspect the resource server authentication challenge and metadata discovery path.",
    "HTTP_401_AUTH_REJECTED": "Inspect issuer, audience, expiry and refresh behavior locally; re-authorize through the client if needed.",
    "BEARER_INVALID_TOKEN": "Check locally whether expiry, revocation, audience or another token validation problem explains the rejection; do not share the token.",
    "BEARER_SCOPE_STATUS_MISMATCH": "Check the server's RFC 6750 status and scope challenge handling.",
    "HTTP_403_SCOPE_REJECTED": "Inspect the challenged scopes and intended operation; request only necessary permissions with user consent.",
    "HTTP_403_FORBIDDEN": "Inspect resource policy and permission handling; do not assume a missing scope or retry blindly.",
    "HTTP_400_INVALID_REQUEST": "Check the client's authorization request construction without exposing credentials.",
    "TOKEN_EXPIRED_NO_REFRESH": "Reconnect or re-authorize explicitly; separately check client/server refresh support and policy.",
    "TOKEN_EXPIRED_REFRESH_FAILED": "Check locally why refresh failed; re-authorize explicitly rather than retrying indefinitely.",
    "TOKEN_EXPIRED_REFRESH_NOT_ATTEMPTED": "Inspect client refresh handling; use its supported flow rather than sharing credentials.",
    "HTTP_OBSERVATION_FORMAT": "Reduce the observation to documented safe fields; discard raw headers, URLs and logs.",
    "HTTP_OBSERVATION_CONFLICT": "Recheck that the reduced observations refer to one response and its recovery context; omit any facts that are not independently known.",
}


def evidence_state(status, reason):
    return {"status": status, "reason": reason}


def redirect_mismatch_subtype(redirect, registered):
    """Classify a rejected exact comparison; never alter match policy."""
    if not isinstance(redirect, str) or not strings(registered):
        return "OTHER"

    def scheme_pair(left, right):
        return (left.startswith("http://") and "https://" + left[7:] == right
                and https_url(right))

    def slash_pair(left, right):
        # Compare the raw strings, keeping the query byte-for-byte.
        path, separator, query = left.partition("?")
        return (not path.endswith("/") and path + "/" + separator + query == right
                and https_url(left) and https_url(right))

    matches = set()
    for candidate in registered:
        if scheme_pair(redirect, candidate) or scheme_pair(candidate, redirect):
            matches.add("HTTP_HTTPS")
        if slash_pair(redirect, candidate) or slash_pair(candidate, redirect):
            matches.add("TRAILING_SLASH")
    return next(iter(matches)) if len(matches) == 1 else "OTHER"


BINDING_MESSAGES = {
    "BINDING_OBSERVATION_INVALID": "Use only the documented redacted resource aliases and a complete audience list.",
    "REQUEST_RESOURCE_MISMATCH": "The supplied request resource differs from the intended resource.",
    "AUDIENCE_RESOURCE_MISMATCH": "The complete supplied audience list excludes the intended resource.",
}


def resource_binding(config):
    field = "resource_binding_observation"
    if field not in config:
        return evidence_state("UNVERIFIED", "BINDING_OBSERVATION_MISSING")
    obs = config[field]
    allowed = {"expected_resource", "requested_resource", "audiences"}

    def alias(value):
        return isinstance(value, str) and re.fullmatch(r"r[1-9][0-9]?", value) is not None

    if (not isinstance(obs, dict) or obs.keys() - allowed
            or any(key in obs and not alias(obs[key])
                   for key in ("expected_resource", "requested_resource"))
            or ("audiences" in obs and (not isinstance(obs["audiences"], list)
                or len(obs["audiences"]) > 99 or not all(map(alias, obs["audiences"]))))):
        return evidence_state("FAIL", "BINDING_OBSERVATION_INVALID")

    expected = obs.get("expected_resource")
    if expected is not None:
        if "requested_resource" in obs and obs["requested_resource"] != expected:
            return evidence_state("FAIL", "REQUEST_RESOURCE_MISMATCH")
        if "audiences" in obs and expected not in obs["audiences"]:
            return evidence_state("FAIL", "AUDIENCE_RESOURCE_MISMATCH")
    if obs.keys() != allowed:
        return evidence_state("UNVERIFIED", "BINDING_OBSERVATION_INCOMPLETE")
    return evidence_state("PASS", "SUPPLIED_RESOURCE_BINDING_AGREES_ONLY")


def individual_checks(config, metadata_complete, binding):
    """Expose narrow outcomes without changing the configured checks or exit codes."""
    unchecked = evidence_state("UNVERIFIED", "METADATA_NOT_FULLY_CHECKED")
    have_metadata = metadata_complete and all(isinstance(config.get(k), dict)
        for k in ("protected_resource_metadata", "authorization_server_metadata"))
    if not have_metadata:
        pkce = redirect = unchecked
    else:
        asm = config["authorization_server_metadata"]
        if "code_challenge_methods_supported" not in asm:
            pkce = evidence_state("UNVERIFIED", "PKCE_ADVERTISEMENT_MISSING")
        elif not strings(asm["code_challenge_methods_supported"]):
            pkce = evidence_state("FAIL", "PKCE_ADVERTISEMENT_INVALID")
        elif "S256" not in asm["code_challenge_methods_supported"]:
            pkce = evidence_state("FAIL", "PKCE_S256_NOT_ADVERTISED")
        else:
            pkce = evidence_state("PASS", "PKCE_S256_ADVERTISED_ONLY")

        if "redirect_uri" not in config and "registered_redirect_uris" not in config:
            redirect = evidence_state("UNVERIFIED", "REDIRECT_OBSERVATION_MISSING")
        elif "redirect_uri" in config and not https_url(config["redirect_uri"]):
            redirect = evidence_state("FAIL", "REDIRECT_URL")
        elif "registered_redirect_uris" in config and (
                not strings(config["registered_redirect_uris"]) or not all(
                    https_url(x) for x in config["registered_redirect_uris"])):
            redirect = evidence_state("FAIL", "REDIRECT_LIST")
        elif "redirect_uri" not in config or "registered_redirect_uris" not in config:
            redirect = evidence_state("UNVERIFIED", "REDIRECT_OBSERVATION_INCOMPLETE")
        elif config["redirect_uri"] not in config["registered_redirect_uris"]:
            redirect = evidence_state("FAIL", "REDIRECT_MISMATCH")
        else:
            redirect = evidence_state("PASS", "SUPPLIED_REDIRECT_MATCH_ONLY")

    # Reject any malformed binding observation as a whole; never present its
    # apparently well-formed subset as reliable evidence. Otherwise the request
    # and complete audience-list comparison are independent.
    if binding["reason"] == "BINDING_OBSERVATION_INVALID":
        request = audience = evidence_state("UNVERIFIED", "BINDING_OBSERVATION_INVALID")
    else:
        obs = config.get("resource_binding_observation", {})
        expected = obs.get("expected_resource")
        if expected is None:
            request = audience = evidence_state("UNVERIFIED", "EXPECTED_RESOURCE_MISSING")
        else:
            if "requested_resource" not in obs:
                request = evidence_state("UNVERIFIED", "REQUEST_RESOURCE_OBSERVATION_MISSING")
            elif obs["requested_resource"] != expected:
                request = evidence_state("FAIL", "REQUEST_RESOURCE_MISMATCH")
            else:
                request = evidence_state("PASS", "SUPPLIED_REQUEST_RESOURCE_MATCH_ONLY")
            if "audiences" not in obs:
                audience = evidence_state("UNVERIFIED", "AUDIENCE_OBSERVATION_MISSING")
            elif expected not in obs["audiences"]:
                audience = evidence_state("FAIL", "AUDIENCE_RESOURCE_MISMATCH")
            else:
                audience = evidence_state("PASS", "SUPPLIED_AUDIENCE_INCLUDES_RESOURCE_ONLY")
    return {
        "pkce_s256_advertisement": pkce,
        "redirect_registration": redirect,
        "request_resource_binding": request,
        "audience_resource_binding": audience,
    }


def report(config, findings, *, strict=False, metadata_complete=True):
    """Add evidence without changing the legacy status/findings contract."""
    config = config if isinstance(config, dict) else {}
    scope_codes = {"SCOPE_INPUT", "REQUEST_SCOPE_FORMAT", "GRANT_SCOPE_FORMAT",
                   "REQUEST_SCOPE_GAP", "GRANT_SCOPE_GAP", "GRANT_SCOPE_REDUCED", "GRANT_SCOPE_EXTRA"}
    runtime_codes = {f["code"] for f in http_findings(config["http_observation"])} if "http_observation" in config else set()
    metadata_error = any(f["level"] == "error" and f["code"] not in scope_codes | runtime_codes | BINDING_MESSAGES.keys()
                         for f in findings)
    metadata = evidence_state("FAIL", "METADATA_CHECK_FAILED") if metadata_error else (
        evidence_state("PASS", "SUPPLIED_METADATA_CHECKED") if metadata_complete else
        evidence_state("UNVERIFIED", "METADATA_NOT_FULLY_CHECKED"))
    required = config.get("required_scopes", [])

    def scopes(field, error_prefix):
        if field not in config:
            return evidence_state("UNVERIFIED", "OBSERVATION_MISSING")
        value = config[field]
        if not scope_list(value):
            return evidence_state("FAIL", "OBSERVATION_INVALID")
        if not scope_list(required) or not required:
            return evidence_state("UNVERIFIED", "REQUIRED_SCOPES_UNSPECIFIED")
        if not set(required).issubset(value):
            return evidence_state("FAIL", error_prefix + "_SCOPE_GAP")
        return evidence_state("PASS", "REQUIRED_SCOPES_PRESENT_IN_SUPPLIED_OBSERVATION")

    def advertised(field):
        doc = config.get(field)
        if not isinstance(doc, dict) or doc.get("scopes_supported") is None:
            return evidence_state("UNVERIFIED", "ADVERTISEMENT_MISSING")
        value = doc["scopes_supported"]
        if not scope_list(value):
            return evidence_state("FAIL", "ADVERTISEMENT_INVALID")
        if not scope_list(required) or not required:
            return evidence_state("UNVERIFIED", "REQUIRED_SCOPES_UNSPECIFIED")
        if not set(required).issubset(value):
            return evidence_state("UNVERIFIED", "ADVERTISEMENT_GAP_NOT_PROOF_OF_DENIAL")
        return evidence_state("PASS", "REQUIRED_SCOPES_ADVERTISED_NOT_GRANTED")

    runtime = evidence_state("UNVERIFIED", "HTTP_OBSERVATION_MISSING")
    if "http_observation" in config:
        obs = config["http_observation"]
        errors = [f for f in findings if f["code"] in runtime_codes and f["level"] == "error"]
        if errors:
            runtime = evidence_state("FAIL", errors[0]["code"])
        elif (obs["status"] == 401 and obs.get("authorization_sent") is False
              and obs.get("www_authenticate", {}).get("bearer") is True
              and "error" not in obs.get("www_authenticate", {})):
            runtime = evidence_state("PASS", "EXPECTED_UNAUTHENTICATED_BEARER_CHALLENGE_ONLY")
        else:
            runtime = evidence_state("UNVERIFIED", "OBSERVATION_NOT_PROOF_OF_AUTHORIZED_OPERATION")
    recommendations = [{"code": f["code"], "action": REMEDIATION.get(
        f["code"], "Review the reported check against the expected configuration before proceeding.")}
        for f in findings]
    if "granted_scopes" not in config:
        recommendations.append({"code": "GRANT_UNVERIFIED",
            "action": "Supply only independently observed granted scope names, or leave the grant unverified."})
    if any(advertised(field)["reason"] == "ADVERTISEMENT_MISSING"
           for field in ("protected_resource_metadata", "authorization_server_metadata")) and metadata_complete:
        recommendations.append({"code": "ADVERTISEMENT_UNVERIFIED",
            "action": "Scope advertisement is missing in at least one document; verify the actual scope policy independently."})
    if runtime["status"] == "UNVERIFIED" and "http_observation" in config:
        recommendations.append({"code": "HTTP_UNVERIFIED",
            "action": "Confirm the context of the reported HTTP response in an authorized read-only test."})
    blocked = any(f["level"] == "error" or strict for f in findings)
    binding = resource_binding(config)
    return {
        "status": "fail" if blocked else "pass", "findings": findings,
        "evidence": {
            "metadata": metadata,
            "resource_scope_advertisement": advertised("protected_resource_metadata"),
            "authorization_server_scope_advertisement": advertised("authorization_server_metadata"),
            "requested_scopes": scopes("requested_scopes", "REQUEST"),
            "granted_scopes": scopes("granted_scopes", "GRANT"),
            "http_observation": runtime,
            "resource_binding": binding,
            **individual_checks(config, metadata_complete, binding),
            "oauth_end_to_end": evidence_state("UNVERIFIED", "NO_OAUTH_FLOW_OR_TOOL_ACCESS_TEST_PERFORMED"),
        },
        "recommendations": recommendations,
    }


def print_report(data, output_format):
    if output_format == "json":
        print(json.dumps(data, indent=2))
        return
    print("Configured checks: " + data["status"].upper())
    for name, state in data.get("evidence", {}).items():
        print(f"{name}: {state['status']} ({state['reason']})")
    for finding in data["findings"]:
        subtype = f" ({finding['subtype']})" if "subtype" in finding else ""
        print(f"{finding.get('level', 'error').upper()} {finding['code']}{subtype}: {finding['message']}")
    for item in data.get("recommendations", []):
        print(f"Next step [{item['code']}]: {item['action']}")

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
    if "http_observation" in config:
        findings.extend(http_findings(config["http_observation"]))
    binding = resource_binding(config)
    if binding["status"] == "FAIL":
        require(False, binding["reason"], BINDING_MESSAGES[binding["reason"]])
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
        if not (strings(registered) and redirect in registered):
            require(False, "REDIRECT_MISMATCH", "Callback must match a registered URI exactly.")
            findings[-1]["subtype"] = redirect_mismatch_subtype(redirect, registered)
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", help="Path to JSON with public metadata and optional redacted scope/HTTP/resource binding observations; no credentials or raw headers")
    parser.add_argument("--strict", action="store_true", help="Fail on warnings too")
    parser.add_argument("--format", choices=("json", "text"), default="json", help="Report format; JSON is the default")
    args = parser.parse_args(argv)
    try:
        config = load(args.config)
        findings = check(config)
    except (OSError, ValueError, TypeError, RecursionError):
        print_report({"status": "invalid_input", "findings": [{"code": "INPUT", "message": "Cannot read bounded, valid JSON."}]}, args.format)
        return 2
    data = report(config, findings, strict=args.strict)
    print_report(data, args.format)
    return int(data["status"] == "fail")


if __name__ == "__main__":
    sys.exit(main())
