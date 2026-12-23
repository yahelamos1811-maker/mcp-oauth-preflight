# MCP OAuth Preflight

A tiny offline, zero-dependency Python checker for HTTPS-based remote Model Context Protocol (MCP) OAuth discovery configuration. It can catch a mismatched resource/issuer, absent PKCE capability, unsuitable registration metadata, or mismatched callback before starting an OAuth flow.

## Quick start

Requires Python 3.10+:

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
- Optional `required_scopes`: expected scope names. Missing advertised scopes are warnings rather than proof of denial.
- Optional `redirect_uri` and `registered_redirect_uris`: compare the expected callback against your registration's HTTPS callback list.

Run `python preflight.py private-input.json --strict` to fail on warnings as well. Exit codes: 0 = configured checks passed, 1 = findings met the failure threshold, 2 = unreadable/malformed/oversized input or invalid CLI usage. JSON output uses fixed finding codes/messages and does not echo submitted metadata values.

## What it does not do

This is a configuration lint tool, not a security audit, OAuth client, protocol conformance suite or token validator. It makes **no network requests**, does not perform login, registration, token handling, redirects, or endpoint verification, and does not establish provenance/authenticity of supplied documents. It intentionally targets HTTPS production-style setups, not loopback/native app callback exceptions. It does not prove access control, CORS, Origin, Referrer-Policy, server-side token validation, registered scopes, or end-to-end interoperability. Use the [official MCP Inspector](https://github.com/modelcontextprotocol/inspector) for actual authorized connection testing.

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
