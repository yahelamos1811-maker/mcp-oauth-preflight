"""Verify a previously built wheel in a fresh venv; no downloads or network probes."""
import argparse
from email.parser import BytesParser
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import venv
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.1.2"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    wheel = parser.parse_args().wheel.resolve(strict=True)
    info = "mcp_oauth_preflight-" + VERSION + ".dist-info/"
    with zipfile.ZipFile(wheel) as archive:
        expected = {
            "mcp_oauth_preflight/__init__.py",
            "mcp_oauth_preflight/demo.py",
            "mcp_oauth_preflight/discover.py",
            "mcp_oauth_preflight/preflight.py",
            "mcp_oauth_preflight/examples/valid.json",
            "mcp_oauth_preflight/examples/demo-mismatch.json",
            "mcp_oauth_preflight/examples/demo-resource-binding.json",
            "mcp_oauth_preflight/examples/demo-scope-migration.json",
        }
        names = set(archive.namelist())
        require({n for n in names if not n.startswith(info)} == expected, "unexpected wheel payload")
        require(info + "licenses/LICENSE" in names, "license missing")
        metadata = BytesParser().parsebytes(archive.read(info + "METADATA"))
        require(metadata["Name"] == "mcp-oauth-preflight", "wrong distribution")
        require(metadata["Version"] == VERSION, "wrong version")
        require(metadata["Requires-Python"] == ">=3.10", "wrong Python requirement")
        require(metadata["License-Expression"] == "MIT", "wrong license")
        require(not metadata.get_all("Requires-Dist"), "unexpected runtime dependencies")
        print("Wheel payload and metadata: PASS")

    env = os.environ.copy()
    env.pop("PYTHONHOME", None)
    env.pop("PYTHONPATH", None)
    env.update({"PIP_NO_INDEX": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1",
                "PIP_CONFIG_FILE": os.devnull, "PYTHONNOUSERSITE": "1"})

    with tempfile.TemporaryDirectory(prefix="mcp-preflight-wheel-") as work:
        work = Path(work)
        virtualenv = work / "env"
        venv.EnvBuilder(with_pip=True).create(virtualenv)
        bin_dir = virtualenv / ("Scripts" if os.name == "nt" else "bin")
        suffix = ".exe" if os.name == "nt" else ""
        py = str(bin_dir / ("python" + suffix))

        def run(cmd):
            return subprocess.run([str(arg) for arg in cmd], env=env, cwd=work,
                                  text=True, capture_output=True, timeout=60, check=False)

        def cli(name):
            return str(bin_dir / (name + suffix))

        install = run([py, "-m", "pip", "install", "--no-index", "--no-deps", wheel])
        require(install.returncode == 0, "local wheel install failed: " + install.stderr)
        require(run([py, "-m", "pip", "check"]).returncode == 0, "pip check failed")
        module_check = run([py, "-I", "-c",
            "import importlib.metadata as md, importlib.util as u, mcp_oauth_preflight as m, sys; "
            "from pathlib import Path; "
            "assert Path(m.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()); "
            f"assert md.version('mcp-oauth-preflight') == {VERSION!r}; "
            "assert u.find_spec('preflight') is None and u.find_spec('discover') is None"])
        require(module_check.returncode == 0, "wheel namespace/import check failed")
        print("Fresh venv installation and namespace: PASS")

        for file, expected_code in (("valid.json", 0), ("demo-mismatch.json", 1),
                                    ("demo-scope-migration.json", 1), ("demo-resource-binding.json", 0),
                                    ("nonexistent.json", 2)):
            path = ROOT / "examples" / file
            installed = run([cli("mcp-oauth-preflight"), path])
            source = run([sys.executable, str(ROOT / "preflight.py"), path])
            require(installed.returncode == source.returncode == expected_code, "exit mismatch: " + file)
            require(json.loads(installed.stdout) == json.loads(source.stdout), "report mismatch: " + file)
        print("Installed offline checker parity (0/1/2): PASS")

        installed_demo = run([cli("mcp-oauth-preflight-demo")])
        source_demo = run([sys.executable, str(ROOT / "demo.py")])
        require(installed_demo.returncode == source_demo.returncode == 0, "bundled demo failed")
        require(installed_demo.stdout == source_demo.stdout, "demo output mismatch")
        print("Installed bundled demo: PASS")

        for args, expected in [
            (["--resource", "https://resource.example/mcp", "--issuer", "https://auth.example"], "AUTHORIZATION_REQUIRED"),
            (["--resource", "https://127.0.0.1/mcp", "--issuer", "https://auth.example", "--authorized"], "UNSAFE_URL"),
            (["--resource", "https://resource.example/mcp", "--issuer", "https://auth.example", "--authorized",
              "--resource-metadata-url", "https://other.example/metadata"], "CROSS_ORIGIN_POINTER"),
            (["--resource", "https://resource.example/mcp", "--issuer", "https://auth.example", "--authorized",
              "--resource-metadata-url", "https://resource.example/mcp"], "PROTECTED_ENDPOINT_REFUSED"),
        ]:
            installed = run([cli("mcp-oauth-discover"), *args])
            source = run([sys.executable, str(ROOT / "discover.py"), *args])
            require(installed.returncode == source.returncode == 2, "discovery rejection exit mismatch")
            report = json.loads(installed.stdout)
            require(report == json.loads(source.stdout), "discovery rejection output mismatch")
            require(report["findings"][0]["code"] == expected and not report["attempts"],
                    "discovery did not reject before network dispatch")
        print("Installed discovery authorization/unsafe-target parity (no network): PASS")


if __name__ == "__main__":
    main()
