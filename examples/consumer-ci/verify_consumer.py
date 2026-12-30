"""Run the exact released composite action's bash step from a separate consumer checkout."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

root = Path(__file__).resolve().parent
action = Path(sys.argv[1]).resolve(strict=True)
def blob(path):
    raw = path.read_bytes()
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

assert action != root and not action.is_relative_to(root) and not root.is_relative_to(action)
assert blob(action / "action.yml") == "5adff5222766af2a000e08769dc2ee721bfa870f"
assert blob(action / "preflight.py") == "8c56038659b5e819ca8e85719d7d86fe40e7e231"
# The released action has one shell run block; extract it verbatim.
action_yml = (action / "action.yml").read_text()
start = "      run: |\n"
assert action_yml.count(start) == 1
script = textwrap.dedent(action_yml.split(start, 1)[1])
assert script.startswith("python - <<'PY'\n") and script.rstrip().endswith("PY")
for fixture, expected_exit, status, reason in [
    ("mcp-preflight-positive.json", 0, "PASS", "SUPPLIED_RESOURCE_BINDING_AGREES_ONLY"),
    ("mcp-preflight-negative.json", 1, "FAIL", "AUDIENCE_RESOURCE_MISMATCH"),
]:
    env = dict(os.environ, GITHUB_WORKSPACE=str(root), GITHUB_ACTION_PATH=str(action), PREFLIGHT_CONFIG=fixture)
    run = subprocess.run(["bash", "-e", "-c", script], cwd=root, env=env,
                         capture_output=True, text=True, timeout=15)
    observed = json.loads(run.stdout)
    assert run.returncode == expected_exit, run.stderr
    assert observed["evidence"]["resource_binding"] == {"status": status, "reason": reason}
    assert observed["evidence"]["oauth_end_to_end"]["status"] == "UNVERIFIED"
    assert observed["evidence"]["metadata"]["status"] == "PASS"
    assert (reason in {f["code"] for f in observed["findings"]}) == (status == "FAIL")
    assert not any(x in run.stdout for x in ("https://service.example", "https://auth.example", "https://client.example"))
    print(f"{fixture}: exit {run.returncode}; binding={status} ({reason}); oauth_end_to_end=UNVERIFIED")
print("Both expected outcomes verified using the actual released composite action shell block.")
