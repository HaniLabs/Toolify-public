#!/usr/bin/env python3
"""Check portable source hygiene without installing or running any GUI runtime."""

import ast
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
ENTRY_POINTS = (
    "README.md", "CONTRIBUTING.md", "SECURITY.md", "THIRD_PARTY_NOTICES.md",
    "docs/README.md", "docs/architecture.md", "docs/support.md",
    "docs/open-source-readiness.md", "docs/releases.md", "CHANGELOG.md", "examples/README.md",
)


def main():
    names = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT
    ).decode().split("\0")
    errors = []
    python_count = 0
    for name in sorted(set(filter(None, names))):
        path = ROOT / name
        if not path.is_file():
            continue
        if name.startswith(("work/", "outputs/", ".state/")):
            errors.append(f"Private/generated path is tracked: {name}")
        if path.suffix == ".py":
            try:
                ast.parse(path.read_text(), filename=name)
                python_count += 1
            except (SyntaxError, UnicodeError) as error:
                errors.append(str(error))
        if path.suffix == ".go" and "workflow.local/program" in path.read_text():
            errors.append(f"Old local-only module import: {name}")
    for name in ENTRY_POINTS:
        path = ROOT / name
        if not path.is_file():
            errors.append(f"Missing contributor entry point: {name}")
            continue
        for target in re.findall(r"\]\(([^)]+)\)", path.read_text()):
            if target.startswith(("https://", "http://", "mailto:", "#")):
                continue
            if not (path.parent / target.split("#", 1)[0]).exists():
                errors.append(f"Broken local link in {name}: {target}")
    if not (ROOT / "go.mod").read_text().startswith("module github.com/HaniLabs/Toolify-sanitized-review\n"):
        errors.append("go.mod must use the canonical repository module path")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Repository checks passed: {python_count} Python sources and {len(ENTRY_POINTS)} documentation entry points.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
