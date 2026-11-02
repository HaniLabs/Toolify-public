#!/usr/bin/env python3
"""Adapt the copied release seed fixture to an archived baseline module."""
import argparse
import os
import stat
import json
from pathlib import Path
import re
import sys


MODULE_PATH = re.compile(r"[A-Za-z0-9._~+/-]+\Z")
IMPORT_BLOCK = re.compile(
    r"(?m)^[ \t]*import[ \t]*\([ \t]*\r?\n(?P<body>.*?)^[ \t]*\)", re.S
)
SINGLE_IMPORT = re.compile(r"(?m)^[ \t]*import[ \t]+(?P<spec>[^\n]+)$")
IMPORT_SPEC = re.compile(
    r'^(?:(?:[A-Za-z_][A-Za-z0-9_]*|\.)\s+)?'
    r'(?P<path>"(?:[^"\\]|\\.)+")\s*(?://.*)?$'
)


def module_path(go_mod: Path) -> str:
    """Read exactly one conservative, shell-safe module path from go.mod."""
    declarations = []
    malformed = []
    for raw_line in go_mod.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line or not line.startswith("module"):
            continue
        if line == "module" or line.startswith(("module ", "module\t")):
            fields = line.split()
            if len(fields) != 2:
                malformed.append(raw_line)
            else:
                declarations.append(fields[1])
        elif line.startswith("module("):
            malformed.append(raw_line)

    if malformed or len(declarations) != 1:
        raise ValueError(f"{go_mod}: expected exactly one unambiguous module directive")
    path = declarations[0]
    parts = path.split("/")
    if (
        not MODULE_PATH.fullmatch(path)
        or len(parts) < 2
        or any(part in {"", ".", ".."} for part in parts)
        or path.startswith("-")
    ):
        raise ValueError(f"{go_mod}: module path is not a safe import path")
    return path


def _import_paths(source: str) -> list[str]:
    """Read import paths from conventional Go import declarations, failing closed."""
    paths = []
    covered = []

    def parse_spec(spec: str) -> None:
        spec = spec.split("//", 1)[0].strip()
        if not spec:
            return
        match = IMPORT_SPEC.fullmatch(spec)
        if not match:
            raise ValueError("release fixture contains an unsupported or malformed import spec")
        try:
            path = json.loads(match.group("path"))
        except json.JSONDecodeError as exc:
            raise ValueError("release fixture contains an invalid quoted import path") from exc
        if not isinstance(path, str) or not path:
            raise ValueError("release fixture contains an empty or invalid import path")
        paths.append(path)

    for match in IMPORT_BLOCK.finditer(source):
        covered.append(match.span())
        for line in match.group("body").splitlines():
            parse_spec(line)

    def in_block(position: int) -> bool:
        return any(start <= position < end for start, end in covered)

    for match in SINGLE_IMPORT.finditer(source):
        if not in_block(match.start()):
            parse_spec(match.group("spec"))

    # Any remaining import declaration is outside the supported forms.
    for match in re.finditer(r"(?m)^[ \t]*import\b", source):
        if not in_block(match.start()) and not any(
            single.start() == match.start() for single in SINGLE_IMPORT.finditer(source)
        ):
            raise ValueError("release fixture contains an unsupported import declaration")
    if not paths:
        raise ValueError("release fixture has no imports")
    return paths


def _rewrite_imports(source: str, candidate: str, baseline: str) -> str:
    """Rewrite candidate paths only inside validated import declarations."""
    edits = []

    def rewritten_spec(spec: str) -> str:
        leading = len(spec) - len(spec.lstrip())
        content = spec.strip()
        match = IMPORT_SPEC.fullmatch(content.split("//", 1)[0].rstrip())
        if not match:
            return spec
        path_literal = match.group("path")
        path = json.loads(path_literal)
        if not path.startswith(candidate + "/"):
            return spec
        replacement = baseline + path[len(candidate):]
        encoded = path_literal[0] + json.dumps(replacement)[1:-1] + path_literal[-1]
        start, end = match.span("path")
        content = content[:start] + encoded + content[end:]
        return spec[:leading] + content + spec[len(spec.rstrip()):]

    blocks = list(IMPORT_BLOCK.finditer(source))
    for match in blocks:
        body = match.group("body")
        lines = body.splitlines(keepends=True)
        edits.append((match.start("body"), match.end("body"), "".join(rewritten_spec(line.rstrip("\r\n")) + line[len(line.rstrip("\r\n")):] for line in lines)))

    for match in SINGLE_IMPORT.finditer(source):
        if any(block.start() <= match.start() < block.end() for block in blocks):
            continue
        spec_start, spec_end = match.span("spec")
        edits.append((spec_start, spec_end, rewritten_spec(match.group("spec"))))

    for start, end, replacement in reversed(edits):
        source = source[:start] + replacement + source[end:]
    return source


def _write_inside_scratch(scratch_root: Path, relative_output: Path, content: str) -> None:
    """Create parents and write beneath scratch without following archived symlinks."""
    if relative_output.is_absolute() or not relative_output.parts or any(
        part in {"", ".", ".."} for part in relative_output.parts
    ):
        raise ValueError("release fixture output must be a clean relative path")
    if "\\" in relative_output.as_posix():
        raise ValueError("release fixture output path contains an unsafe separator")

    root_arg = scratch_root.absolute()
    try:
        root_info = root_arg.lstat()
    except FileNotFoundError as exc:
        raise ValueError("release scratch root does not exist") from exc
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise ValueError("release scratch root must be a real directory")
    root = root_arg.resolve(strict=True)
    target = root.joinpath(*relative_output.parts)
    parent = root

    for part in relative_output.parts[:-1]:
        parent = parent / part
        try:
            info = parent.lstat()
        except FileNotFoundError:
            parent.mkdir(mode=0o700)
            info = parent.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ValueError("release fixture output has a symlink or non-directory parent")
        resolved_parent = parent.resolve(strict=True)
        if not resolved_parent.is_relative_to(root):
            raise ValueError("release fixture output parent escapes the scratch root")

    parent = target.parent.resolve(strict=True)
    if not parent.is_relative_to(root):
        raise ValueError("release fixture output parent escapes the scratch root")
    try:
        target_info = target.lstat()
    except FileNotFoundError:
        target_info = None
    if target_info is not None:
        if stat.S_ISLNK(target_info.st_mode):
            raise ValueError("release fixture output target is a symlink")
        if not stat.S_ISREG(target_info.st_mode):
            raise ValueError("release fixture output target is not a regular file")

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        output.write(content)


def adapt(
    candidate_go_mod: Path,
    baseline_go_mod: Path,
    source_path: Path,
    scratch_root: Path,
    relative_output: Path,
) -> None:
    candidate = module_path(candidate_go_mod)
    baseline = module_path(baseline_go_mod)
    source = source_path.read_text(encoding="utf-8")
    imports = _import_paths(source)

    if candidate == baseline:
        if not any(path.startswith(candidate + "/") for path in imports):
            raise ValueError("release fixture is missing candidate module imports")
        output = source
    else:
        candidate_imports = [path for path in imports if path.startswith(candidate + "/")]
        baseline_imports = [path for path in imports if path.startswith(baseline + "/")]
        if not candidate_imports:
            raise ValueError("release fixture is missing candidate module imports")
        if baseline_imports:
            raise ValueError("release fixture imports both candidate and baseline modules ambiguously")

        output = _rewrite_imports(source, candidate, baseline)
        rewritten_imports = _import_paths(output)
        if not any(path.startswith(baseline + "/") for path in rewritten_imports):
            raise ValueError("release fixture adaptation did not produce baseline module imports")
        if any(path.startswith(candidate + "/") for path in rewritten_imports):
            raise ValueError("release fixture adaptation left candidate module imports")

    _write_inside_scratch(scratch_root, relative_output, output)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--candidate-go-mod", type=Path, required=True)
    parser.add_argument("--baseline-go-mod", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--scratch-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        adapt(
            args.candidate_go_mod,
            args.baseline_go_mod,
            args.source,
            args.scratch_root,
            args.output,
        )
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"release fixture adaptation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
