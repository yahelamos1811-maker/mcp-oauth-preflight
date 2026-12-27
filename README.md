# MCP OAuth Preflight

A tiny offline, zero-dependency Python checker for HTTPS-based remote Model Context Protocol (MCP) OAuth discovery configuration. It can catch a mismatched resource/issuer, absent PKCE capability, unsuitable registration metadata, or mismatched callback before starting an OAuth flow.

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
Missing edit scope: FAIL (exit 1)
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

Run `python preflight.py private-input.json --strict` to fail on warnings as well. Exit codes: 0 = configured checks passed, 1 = findings met the failure threshold, 2 = unreadable/malformed/oversized input or invalid CLI usage. JSON output uses fixed finding codes/messages and does not echo submitted metadata values.

## Check on every configuration change in GitHub Actions

For a public repository, a standard GitHub-hosted runner is free. Keep actual credentials and private metadata out of your repository and workflows; commit a **synthetic or public** test fixture only. The checker does not fetch metadata or contact any service.

After checking out a repository containing `mcp-preflight.json`, a workflow can use the composite action in this repository. Replace `FULL_COMMIT_SHA` with the exact reviewed commit SHA from this repository; GitHub recommends pinning third-party actions to full commit SHAs.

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
      - uses: yahelamos1811-maker/mcp-oauth-preflight@FULL_COMMIT_SHA
        with:
          config: mcp-preflight.json
```

Use `examples/valid.json` as the schema. The action propagates the checker's exact exit status; a failing finding blocks that job. Our own [workflow](.github/workflows/preflight.yml) also runs the regression tests and confirms that the intentionally broken fixture fails. A green check validates only the supplied configuration and observed scopes, not real OAuth behavior or server authorization.

## What it does not do

This is a configuration lint tool, not a security audit, OAuth client, protocol conformance suite or token validator. It makes **no network requests**, does not perform login, registration, token handling, redirects, or endpoint verification, and does not establish provenance/authenticity of supplied documents or scope observations. It intentionally targets HTTPS production-style setups, not loopback/native app callback exceptions. It does not prove access control, CORS, Origin, Referrer-Policy, server-side token validation, registered scopes, or end-to-end interoperability. Use the [official MCP Inspector](https://github.com/modelcontextprotocol/inspector) for actual authorized connection testing.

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
