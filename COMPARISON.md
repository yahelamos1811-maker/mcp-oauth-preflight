# Six-fixture comparison (2026-12-23)

This small offline experiment compares the initial Preflight release with [VULK mcp-doctor](https://github.com/VULK-dev/vulk-mcp-server/blob/main/src/doctor.ts) v2.0.0 (doctor.ts Git blob SHA 8ab33e2a3f1a91496e5769bc88b016e2fa3f31cb). We ran the latter's exported diagnose function using its supported injected fetch option; no live endpoint was contacted. Every response used fictional metadata, and the mock returned a 401 Bearer challenge with a resource metadata pointer plus the two corresponding JSON documents. Tested with Node 24 and Python 3.12.

| Fixture | Preflight | mcp-doctor |
|---|---|---|
| Valid configuration | Pass | Pass, warnings |
| Issuer mismatch | Fail | Fail |
| Missing PKCE S256 | Fail | Fail |
| Resource mismatch | Fail | Fail |
| Callback differs by a trailing slash | Fail: REDIRECT_MISMATCH | Pass, callback list not an input |
| DCR selected, registration endpoint absent | Fail: DCR_ENDPOINT | Pass, registration warning |

This is a comparison of **different scopes**, not a claim of superiority. The other tool can exercise live discovery, challenge and CORS advertisement, and flags several capabilities this checker does not cover. Its callback behavior is not a bug: the expected callback and registered list are additional local configuration inputs in Preflight. A DCR endpoint is not required for a pre-registered client or CIMD, so only the explicitly selected mode is enforced here. The sample is not evidence of real-world adoption or production authentication success.

## Try the failing callback fixture

```sh
python preflight.py examples/demo-mismatch.json
# Expected status: fail, code REDIRECT_MISMATCH, exit 1
python preflight.py examples/valid.json
# Expected status: pass, exit 0
```

Change the expected callback to exactly match its registered counterpart; do not relax callback checking. Never include credentials, logs or private user records in a shared issue.

We welcome specific feedback from actual MCP developers: would comparing local, sanitized configuration before deployment help your workflow? If not, what do your existing tooling and tests already cover?
