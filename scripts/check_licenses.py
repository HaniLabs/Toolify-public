#!/usr/bin/env python3
"""Verify declared Go dependency versions and retained license bytes against cache."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    go = os.environ.get("GO", "go")
    def command(*args):
        return subprocess.check_output([go, *args], cwd=ROOT)
    manifest = json.loads((ROOT / "third_party/dependencies.json").read_text())
    declared = json.loads(command("mod", "edit", "-json"))["Require"]
    expected = {row["module"]: row["version"] for row in manifest}
    if {row["Path"]: row["Version"] for row in declared} != expected:
        raise RuntimeError("Go dependencies changed; review versions, terms and retained notices")
    for row in manifest:
        module = json.loads(command("list", "-m", "-json", row["module"]))
        if module.get("Replace") or module["Version"] != row["version"]:
            raise RuntimeError("Unreviewed module replacement or version: " + row["module"])
        upstream = Path(module["Dir"]) / "LICENSE"
        retained = ROOT / row["notice"]
        if upstream.read_bytes() != retained.read_bytes() or hashlib.sha256(retained.read_bytes()).hexdigest() != row["sha256"]:
            raise RuntimeError("License notice mismatch: " + row["module"])
    # New transitive modules linked by project packages also require a notice review.
    linked = command("list", "-mod=readonly", "-deps", "-f", "{{if .Module}}{{if not .Module.Main}}{{.Module.Path}}{{end}}{{end}}", "./...").decode().splitlines()
    if set(filter(None, linked)) - set(expected):
        raise RuntimeError("A linked transitive module has no reviewed notice")
    print(f"Verified versions and exact license bytes for {len(manifest)} Go modules; external runtimes are not bundled.")


if __name__ == "__main__":
    main()
