# MCP OAuth Preflight

A tiny offline, zero-dependency Python checker for HTTPS-based remote Model Context Protocol (MCP) OAuth discovery configuration. It can catch a mismatched resource/issuer, absent PKCE capability, unsuitable registration metadata, or mismatched callback before starting an OAuth flow.

## Install the versioned command-line tools

Python 3.10+ is required. Install a tagged GitHub release into your own virtual environment (Git and a Python build environment are needed for this source-install route). The following command installs version 0.1.2 once its tag is published:

```sh
python -m pip install "git+https://github.com/yahelamos1811-maker/mcp-oauth-preflight.git@v0.1.2"
mcp-oauth-preflight-demo
```

Version `0.1.2` uses no runtime dependencies. The source installation may download Python build tools, but running the offline commands requires no network access. A built wheel can also be installed locally with `python -m pip install --no-index --no-deps ./mcp_oauth_preflight-0.1.2-py3-none-any.whl`. The package is not advertised as published on PyPI; do not use a bare package-index name to install it.

Installed commands:

- `mcp-oauth-preflight private-input.json [--strict]`: the original offline checker and exit codes.
- `mcp-oauth-preflight-demo`: runs the two bundled synthetic fixtures locally.
- `mcp-oauth-discover --resource https://resource.example/public/mcp --issuer https://auth.example/tenant --authorized`: optional discovery, only on explicitly authorized services; never supply tokens or credentials.

The checkout-based commands and GitHub Action below remain supported. The bundled demo is synthetic, not proof of a live connection.

To build and verify a wheel without fetching dependencies when compatible setuptools and wheel are already installed:

```sh
python -m pip wheel --no-index --no-deps --no-build-isolation --wheel-dir dist .
python tests/verify_wheel.py dist/mcp_oauth_preflight-0.1.2-py3-none-any.whl
```

## Try the tool in 30 seconds

Requires Python 3.10+ and a local checkout. Nothing to install beyond Python:

```sh
git clone https://github.com/yahelamos1811-maker/mcp-oauth-preflight.git
cd mcp-oauth-preflight
python demo.py
```

Expected output:

```text
Valid configuration: PASS (exit 0)
  Granted scope evidence: UNVERIFIED
  End-to-end OAuth: UNVERIFIED
Missing edit scope: FAIL (exit 1)
  Granted scope evidence: FAIL
  End-to-end OAuth: UNVERIFIED
  GRANT_SCOPE_GAP
  REQUEST_SCOPE_GAP
Both synthetic checks behaved as expected. No network, account or credentials needed.
```

The negative case is **intentionally** rejected. The demo itself exits 0 only if both fixtures behave as expected. It does not test a live service.

## Quick start for your own metadata

```sh
python preflight.py examples/valid.json
python -m unittest discover -s tests -v
```

Copy the example to a private local JSON file and replace the sample values with **public discovery metadata** and the expected identifiers for a service you administer. Do not include credentials, tokens, authorization codes, cookies, user records or real request logs.

Input fields:

- `resource`: expected canonical HTTPS MCP resource.
- `issuer`: expected selected HTTPS authorization server identifier.
- `protected_resource_metadata` and `authorization_server_metadata`: the JSON documents from your configured endpoints.
- Optional `registration_mode`: `preregistered`, `dcr`, `cimd` or `unspecified`. DCR is useful for legacy client interoperability; CIMD support varies.
- Optional `required_scopes`: scope names required by your intended functionality. Missing advertised scopes are warnings rather than proof of denial.
- Optional `requested_scopes`: only the scope tokens observed in the client's authorization request, as a JSON array.
- Optional `granted_scopes`: only the scope tokens independently observed in the actual grant, as a JSON array. Omit if unknown. Do not paste a token response, authorization URL, credentials, or logs.
- Optional `redirect_uri` and `registered_redirect_uris`: compare the expected callback against your registration's HTTPS callback list.

Run `python preflight.py private-input.json --strict` to fail on warnings as well, or add `--format text` for a human-readable report. Exit codes: 0 = configured checks passed, 1 = findings met the failure threshold, 2 = unreadable/malformed/oversized input or invalid CLI usage. JSON output uses fixed finding codes/messages and does not echo submitted metadata values.

## Evidence: configuration passing is not OAuth passing

The JSON report preserves its original `status` and `findings` fields and exit codes. New additive `evidence` and `recommendations` fields make the limits explicit. The original lowercase `status: pass` means only that configured checks did not fail under the selected threshold; it does **not** mean OAuth succeeded. Evidence uses uppercase `PASS`, `FAIL`, or `UNVERIFIED` and a fixed `reason`.

- `metadata`: supplied metadata checks, not an authenticated request or network verification.
- `resource_scope_advertisement` / `authorization_server_scope_advertisement`: comparisons with the advertised scope lists. Absent lists and gaps are unverified, not proof of denial.
- `requested_scopes` / `granted_scopes`: independent comparisons with the intended required scopes. Missing means UNVERIFIED; an explicit empty list fails if any scope is required. A nonempty list missing a required scope also fails. Without specified required scopes, a present list alone is UNVERIFIED. Never provide a partial observation as if it were complete; omit it when actual scope coverage is unknown.
- `http_observation`: optional diagnostic of a reported HTTP response, not a live test.
- `pkce_s256_advertisement`: whether the supplied authorization server metadata explicitly advertises S256, not whether PKCE worked. Missing advertisement is UNVERIFIED evidence while the existing preflight profile still requires it. An explicit list without S256 (or malformed list) fails the narrow check.
- `redirect_registration`: exact HTTPS callback comparison with the supplied registered list. Absent or incomplete valid observations are UNVERIFIED; any supplied invalid HTTPS/list or exact mismatch is FAIL. Existing configured-check failure thresholds remain unchanged.
- `request_resource_binding` / `audience_resource_binding`: independent comparisons against the same redacted expected resource alias. A matching observed request can pass even if the audience is absent, and vice versa. Missing expected resource or comparison evidence is UNVERIFIED; an explicit mismatch fails. Malformed binding observations are rejected as a whole. Neither comparison validates a token or proves authorization.
- `oauth_end_to_end`: always UNVERIFIED because neither offline checking nor metadata discovery completes OAuth or checks tool access.

For CI, keep the existing exit threshold for linting, then check the individual evidence field your application needs. For example, require `evidence.granted_scopes.status == "PASS"` only when independent, complete grant observation is part of your test. Informational UNVERIFIED states do not alter the exit code, even under `--strict`. Fixed remediation text is included for relevant findings without echoing identifiers or scope names.

## Diagnose callback and resource binding offline

A callback is accepted only on character-for-character equality with a
registered URI, subject to the HTTPS-only policy. `REDIRECT_MISMATCH` marks
a failed exact comparison. Its fixed `subtype` is `TRAILING_SLASH`, `HTTP_HTTPS`, or
`OTHER` (including ambiguous lists). The subtype is diagnostic only: it
never normalizes callbacks, relaxes HTTPS policy, or echoes either callback.

For a separate optional check, add the following synthetic observation to
the valid example:

```json
{"resource_binding_observation": {
  "expected_resource": "r1", "requested_resource": "r1", "audiences": ["r1"]
}}
```

Use only aliases `r1` through `r99`. Independently identify the intended
resource, the resource from the observed request, and the complete independently
observed audience identifiers (aud) for the same synthetic or redacted
issuance/flow, not the server's configured audience allowlist. Then map exactly
equal identifiers to the same alias and different ones to different aliases.
Keep the alias mapping local. Never enter actual identifiers, credentials,
tokens, raw requests or logs; do not infer any fields from discovery or HTTP
status. If complete audiences are unknown, omit that field rather than
submitting an empty list; empty denotes an observed absence of audiences.

`evidence.resource_binding` reports PASS only when both the requested
resource and the supplied complete audience list agree with the intended
resource (membership, not sole audience). A known disagreement with the
intended resource or malformed observation is FAIL; otherwise incomplete or
absent evidence is UNVERIFIED. If the intended resource is unknown, valid
request and audience observations remain UNVERIFIED even if they differ.
PASS is only agreement among the supplied observations, not validation of
any token, server policy, grant, scope, or authorization. No token parsing
or network operation is performed; end-to-end OAuth remains UNVERIFIED.
Try `python preflight.py examples/demo-resource-binding.json` for the
synthetic case.

## Diagnose a reported 401 or 403 offline

Optional `http_observation` accepts only a manually reduced, synthetic or redacted observation. **Do not paste raw WWW-Authenticate headers, Authorization headers, tokens, request URLs, token responses, error descriptions or logs.** The checker does not parse, fetch, decode, refresh, validate or replay a token. Here is a synthetic example to add to the existing valid JSON configuration:

```json
{
  "http_observation": {
    "status": 401,
    "authorization_sent": true,
    "www_authenticate": {
      "bearer": true,
      "error": "invalid_token",
      "resource_metadata_present": true
    },
    "token_expired": true,
    "refresh_available": false
  }
}
```

Only `status` (integer HTTP status 100–599) is required. The other fields can be omitted when unknown. `authorization_sent`, `token_expired`, and `refresh_available` are booleans representing independently observed facts, not guesses. Optional `refresh_outcome` is `not_attempted`, `succeeded` or `failed`. The nested challenge accepts `bearer` and `resource_metadata_present` booleans, plus `error` (`invalid_request`, `invalid_token`, `insufficient_scope`, or `other` for an unrecognized value); a recognized Bearer error requires `bearer: true`. Do not include the metadata URL itself. A false pointer flag is not automatically a failure: the well-known fallback can be valid. An unknown challenge is not automatically a missing challenge.

The example reports a rejected authenticated request, a reported `invalid_token` error, and reported expiry without refresh. It recommends reconnecting explicitly and inspecting refresh support. `invalid_token` alone is **not** proof of expiry. A 401 on an intentionally unauthenticated request with a bare Bearer challenge can pass that narrow challenge check; a 401 after authorization was sent fails. A reported 403 with `insufficient_scope` identifies an access gap; a generic 403 does not prove a scope gap. A 200 never establishes end-to-end OAuth success. Invalid observation shapes are errors, with fixed text that never echoes input values. Token-endpoint errors such as `invalid_grant` and `invalid_target` are outside this resource-server challenge input: neither error alone establishes which redirect, PKCE, grant, or resource parameter caused the rejection. Check the separate configuration evidence and locally inspect the authorized client/server context without sharing raw token responses. These fields must refer to the same response and its recovery context. Contradictory observations (for example, authorization not sent but token expiry or a completed refresh outcome reported, or refresh unavailable yet attempted) are rejected with HTTP_OBSERVATION_CONFLICT rather than diagnosing a particular failure or passing a challenge. Omit uncertain observations; do not infer them. Use the ordinary offline CLI for this diagnostic; no network is needed.

References for these distinctions: [RFC 6750 Section 3](https://www.rfc-editor.org/rfc/rfc6750.html#section-3), [RFC 6749 Section 6](https://www.rfc-editor.org/rfc/rfc6749.html#section-6), and [MCP authorization / discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery).

## Optional live metadata collection (local use only)

The offline checker and GitHub Action remain offline. If you administer an MCP service and have permission to retrieve public metadata **at both the resource and issuer domains**, use the separate collector:

```sh
python discover.py --resource https://resource.example/public/mcp --issuer https://auth.example/tenant --authorized
```

Replace the example domains with your own authorized HTTPS URLs. The expected issuer must be independently known; the collector never selects an issuer or a network target from an untrusted response. It first requests the path-specific resource metadata (RFC 9728), then the origin-root fallback if the first URL returns 404 or 410. It checks the exact resource and verifies that the expected issuer is actually advertised before retrieving that issuer's metadata. It tries RFC 8414 and the two applicable OpenID Connect discovery paths in the documented order, falling back only on 404/410. A successful retrieval is checked with the same existing metadata rules (including PKCE and optional registration mode). A conflicting or invalid document is not silently skipped.

If a client already received a `WWW-Authenticate` challenge, you may independently copy **only** its non-secret `resource_metadata` URL (not the whole header or any token) and pass it via `--resource-metadata-url`. It is explicitly supplied and must be on the same HTTPS origin as the expected resource but cannot be the protected resource URL itself. This is a convenience for testing a known pointer; the collector does not make a request to the protected MCP endpoint, parse challenges, validate any authenticated response, or establish that a real client received a 401.

Optional flags: repeat `--required-scope journal:edit` for expected scope names; `--registration-mode preregistered|dcr|cimd`; `--strict` to treat warnings as failures. Requested/granted scopes are never inferred; for actual independent non-secret observations continue using the original offline JSON workflow.

Output includes fixed path labels and status observations, not fetched URL values, document content, headers or response bodies. Exit 0 = observed metadata checks passed, 1 = a metadata finding (or strict warning) failed the check, 2 = discovery could not be completed, including input validation, missing metadata, rejected redirects, transport failure or timeout. `METADATA_NOT_FOUND` is not proof that authorization is unsupported; a service may publish the URL only in a challenge. `RESOURCE_MISMATCH`, `ISSUER_NOT_ADVERTISED` and `ISSUER_MISMATCH` mean identifiers did not agree. `TOTAL_TIMEOUT` means the 24-second process watchdog elapsed. Other fixed discovery codes distinguish URL/DNS safety, response format/size, authorization and transport failures.

Security boundaries: intended only as a local command on services for which you are authorized, not a network-facing or multi-tenant scanning service. No credentials, cookies, proxy use, authorization flows, token handling, POST, client registration, callbacks, endpoint probing or redirect following. The collector accepts ASCII HTTPS DNS hostnames on port 443, simple paths, no literal IPs, query, fragment, userinfo, encoded path or dot segments. Each metadata request rejects non-global/special-address and mixed DNS answers, pins its connection to a checked public address, verifies TLS for the original hostname, uses a 4-second socket timeout, reads at most 1,000,001 bytes, and has an overall 24-second worker watchdog. It does not validate routing inside TLS or all network boundaries; use normal egress restrictions. It intentionally refuses unsupported URLs, HTTP redirects, non-JSON responses and compression. Discovery output also labels the grant and end-to-end OAuth evidence UNVERIFIED. Use the offline option when this limited profile cannot retrieve your metadata.

A PASS is not evidence of OAuth completion, authorization to tools, callback correctness, granted scope, browser behavior, security, or a working connection. No real service was targeted by the regression tests.

## Check on every configuration change in GitHub Actions

For a public repository, a standard GitHub-hosted runner is free. Keep actual credentials and private metadata out of your repository and workflows; commit a **synthetic or public** test fixture only. The checker does not fetch metadata or contact any service.

After checking out a repository containing `mcp-preflight.json`, a workflow can use the composite action in this repository. The example pins the reviewed implementation commit; GitHub recommends pinning third-party actions to full commit SHAs.

```yaml
name: MCP OAuth configuration check
on:
  push:
    paths: ['mcp-preflight.json', '.github/workflows/mcp-preflight.yml']
  pull_request:
    paths: ['mcp-preflight.json', '.github/workflows/mcp-preflight.yml']
permissions:
  contents: read
jobs:
  preflight:
    if: ${{ github.event.repository.private == false }}
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - uses: yahelamos1811-maker/mcp-oauth-preflight@1248b8765cdcceb67eb3740e1727b37a7a88ebce
        with:
          config: mcp-preflight.json
```

For a copyable **consumer CI example** with matching, deliberately mismatched and missing resource audiences, see [examples/consumer-ci](examples/consumer-ci/README.md). The release-pinned example shows how a consumer can require `evidence.resource_binding.status == "PASS"` in addition to the lint exit code, so incomplete evidence cannot silently pass that stricter policy. The local verifier checks the actual composite action shell step from a separate consumer directory and exercises the explicit gate. It does not test a live OAuth connection.

Use `examples/valid.json` as the schema. The action propagates the checker's exact exit status; a failing finding blocks that job. Our own [workflow](.github/workflows/preflight.yml) also runs the regression tests and confirms that the intentionally broken fixture fails. A green check validates only the supplied configuration and observed scopes, not real OAuth behavior or server authorization.

## What it does not do

This is a configuration lint tool, not a security audit, OAuth client, protocol conformance suite or token validator. The original checker makes **no network requests**; the separate opt-in collector only retrieves the explicitly authorized metadata URLs. Neither performs login, registration, token handling, redirects or protected endpoint verification, or establishes actual scope grants. It intentionally targets HTTPS production-style setups, not loopback/native app callback exceptions. It does not prove access control, CORS, Origin, Referrer-Policy, server-side token validation, registered scopes, or end-to-end interoperability. Use the [official MCP Inspector](https://github.com/modelcontextprotocol/inspector) for actual authorized connection testing.

The profile is scoped to advertised authorization-code support and S256 for common MCP clients, not arbitrary OAuth deployments. Optional discovery capabilities and advertised scope lists may not describe every legitimate deployment.

## References

- [MCP authorization server discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery)
- [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html)
- [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html)

## Contributions

Issues with synthetic minimal fixtures and reproducible expected/actual results are welcome. Do not submit private metadata, credentials, or production logs. Changes should include regression tests; avoid new dependencies unless there is a demonstrated need.

Initial release candidate; adoption and production suitability have not been established.

## 30-second reproduction and comparison

Run `python preflight.py examples/demo-mismatch.json` to see a deliberately mismatched callback fail, then run the valid example. See [six-fixture comparison](COMPARISON.md) for the measured behavior versus mcp-doctor and the limits of the comparison.

## Scope migration: why an advertised tool may still be unavailable

Imagine an MCP server adds an edit feature and advertises a new scope. An existing client's OAuth request still lists only read/add scopes, and the grant cannot establish edit access. Discovery metadata alone can look correct.

```sh
python preflight.py examples/demo-scope-migration.json
```

This completely synthetic example returns exit status 1 with `REQUEST_SCOPE_GAP` and `GRANT_SCOPE_GAP`. No credentials, user data, live service URLs, or network calls are involved.

The new optional observations separate four different stages:

| Signal | Interpretation |
| --- | --- |
| Required but not advertised | Warning; verify server policy. |
| Required but not requested | Error for the intended functionality; inspect the client scope configuration. |
| Required but not granted | Error for the intended functionality; do not claim the new feature is available. |
| Requested but not granted | Warning; narrower consent or policy can be intentional. |
| Granted but not requested | Warning; review explicit defaults and least privilege. |

Scope tokens are case-sensitive and compared as sets. An explicitly empty array represents no observed scopes; omitting a field means unknown. Discovery lists can be absent or incomplete. OAuth permits a token response to omit scope in some cases; this checker does not infer effective scopes from an omitted observation. A passing report does not prove that tools are exposed or that writes are properly authorized. Confirm with authorized end-to-end read-only tests. Never expand permissions automatically to silence a finding.
