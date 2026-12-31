"""Example consumer policy: require PASS in the checker's JSON, in addition to lint."""
import json
import sys


def main():
    try:
        report = json.load(sys.stdin)
        status = report["evidence"]["resource_binding"]["status"]
    except (ValueError, KeyError, TypeError, OSError):
        print("Resource binding evidence missing or malformed.", file=sys.stderr)
        return 2
    if status != "PASS":
        print("Resource binding evidence must be PASS.", file=sys.stderr)
        return 1
    print("Resource binding evidence: PASS (supplied observations only).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
