# Consumer example: MCP OAuth Preflight v0.1.2

The two synthetic files differ only in the observed audience alias: positive r1, negative r2. Expected resource and requested resource are both r1. The negative fixture is intentionally rejected, not a broken demo.

1. Copy both JSON files into the root of a **public** example consumer repository (no actual metadata, tokens or credentials).
2. Copy the sample workflow `workflow-example.yml` to `.github/workflows/mcp-preflight-example.yml`. It uses the immutable released action commit, runs manually on workflow_dispatch, and treats an intentional rejection as the expected outcome.
3. For local verification without GitHub-hosted CI, obtain a separate checkout of the action at the exact release commit `1248b8765cdcceb67eb3740e1727b37a7a88ebce`, then run `python verify_consumer.py /path/to/separate/action-checkout`. This invokes the **actual** released composite action's bash block, with a different GITHUB_WORKSPACE and GITHUB_ACTION_PATH.

This is offline lint evidence only. It does not authenticate, decode tokens, validate grants or prove security/interoperability. OAuth end-to-end remains UNVERIFIED. The sample workflow was not run by GitHub Actions. Its negative check asserts a failing action; the separate local verifier asserts exact exit 1 and AUDIENCE_RESOURCE_MISMATCH.

Only the example files are provided here. The workflow is not active until you copy it to the consumer repository's `.github/workflows/` directory. No credentials or real service data are needed.
