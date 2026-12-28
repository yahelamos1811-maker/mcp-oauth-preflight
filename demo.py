"""Run two built-in synthetic preflight cases, with no configuration needed."""
from pathlib import Path
import json
import subprocess
import sys

ROOT = Path(__file__).resolve().parent

def main():
    cases = [
        ("Valid configuration", "valid.json", 0, set()),
        ("Missing edit scope", "demo-scope-migration.json", 1,
         {"REQUEST_SCOPE_GAP", "GRANT_SCOPE_GAP"}),
    ]
    for name, file, expected_exit, expected_codes in cases:
        result = subprocess.run(
            [sys.executable, str(ROOT / "preflight.py"), str(ROOT / "examples" / file)],
            capture_output=True, text=True, check=False,
        )
        try:
            report = json.loads(result.stdout)
            codes = {finding["code"] for finding in report["findings"]}
            actual_status = report["status"]
        except (ValueError, TypeError, KeyError):
            print(f"{name}: unexpected output")
            return 1
        expected_status = "pass" if expected_exit == 0 else "fail"
        if (result.returncode, actual_status, codes) != (expected_exit, expected_status, expected_codes):
            print(f"{name}: unexpected result (exit {result.returncode}, codes {sorted(codes)})")
            return 1
        print(f"{name}: {actual_status.upper()} (exit {result.returncode})")
        print("  Granted scope evidence: " + report["evidence"]["granted_scopes"]["status"])
        print("  End-to-end OAuth: " + report["evidence"]["oauth_end_to_end"]["status"])
        for code in sorted(codes):
            print(f"  {code}")
    print("Both synthetic checks behaved as expected. No network, account or credentials needed.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
