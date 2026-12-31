# Consumer example: MCP OAuth Preflight v0.1.2

These three synthetic files keep the same intended resource and observed requested resource (r1). The audience is r1, r2, or omitted (unknown). The negative fixture is intentionally rejected, not a broken demo. Missing evidence is intentionally **UNVERIFIED**, not proof of an absent audience.

| Fixture | Binding evidence | Lint exit (including `--strict`) | Explicit consumer gate exit |
| --- | --- | --- | --- |
| `mcp-preflight-positive.json` | PASS | 0 | 0 |
| `mcp-preflight-negative.json` | FAIL | 1 | 1 |
| `mcp-preflight-incomplete.json` | UNVERIFIED | 0 | 1 |

If your CI policy requires independently supplied resource binding evidence, require `evidence.resource_binding.status == "PASS"` **in addition to** a successful lint exit. The checker intentionally does not treat informational UNVERIFIED states as errors, even under `--strict`. The release-pinned action propagates the lint exit code but does not expose the JSON report as an output. The sample therefore invokes the offline CLI from the same exact commit for the extra consumer gate:

```bash
set -o pipefail
python /path/to/released-checkout/preflight.py mcp-preflight-positive.json --strict \
  | python require_resource_binding.py
```

`require_resource_binding.py` reads the checker's JSON on stdin; it exits nonzero if the status is not PASS or the required report structure is absent. Keep `pipefail` (or check the CLI exit separately) so a lint failure cannot be masked by the gate. This is a consumer-specific policy, not a change in the checker's lint semantics.

1. Copy all three JSON files and `require_resource_binding.py` into the root of a **public** example consumer repository (no actual metadata, tokens or credentials).
2. Copy `workflow-example.yml` to `.github/workflows/mcp-preflight-example.yml`. It uses the immutable released action and source commit, runs manually on workflow_dispatch, and treats the intentional negative gate outcomes as expected. Only normal GitHub source/code checkout is needed; all diagnostic checks run offline.
3. For local verification without GitHub-hosted CI, obtain a separate checkout of the action at exact release commit `1248b8765cdcceb67eb3740e1727b37a7a88ebce`, then run `python verify_consumer.py /path/to/separate/action-checkout`. It checks the actual released composite action shell step, the strict CLI exit and the consumer gate against all three fixtures.

This is offline lint evidence only. PASS means agreement among supplied observations (audience membership, not sole audience). It does not authenticate, decode tokens, validate grants or prove security/interoperability. OAuth end-to-end remains UNVERIFIED in every case. The sample workflow is not active until you copy it into a consumer's `.github/workflows/` directory; the local verifier does not run GitHub-hosted Actions.

On main after the release, `evidence.request_resource_binding` and `evidence.audience_resource_binding` also report independent checks. If a consumer requires one or both, explicitly require PASS for each needed field. Those fields are not part of the pinned v0.1.2 report; its aggregate `evidence.resource_binding` gate above already requires both supplied observations to agree.
