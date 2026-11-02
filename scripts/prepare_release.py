#!/usr/bin/env python3
"""Stage a reproducible source candidate from a clean Git commit; never publish."""

import argparse
import ctypes
import errno
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def git(root, *args, stderr=None):
    # Ignore environment overrides that could point Git at another repository
    # while making the source directory appear to be its worktree.
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    return subprocess.check_output(["git", *args], cwd=root, env=env, stderr=stderr)


def require_repository_root(root):
    """Reject extracted or nested source trees before inspecting Git contents."""
    try:
        top = git(root, "rev-parse", "--show-toplevel", stderr=subprocess.DEVNULL).decode().strip()
    except (OSError, subprocess.CalledProcessError, UnicodeError):
        raise ValueError("Source must be the Git repository top-level directory") from None
    if not top or Path(top).resolve() != Path(root).resolve():
        raise ValueError("Source must be the Git repository top-level directory")


def publish_directory(stage, output):
    """Atomically publish a completed directory without replacing a path.

    Only supported hosts with a native exclusive rename are accepted. An
    ordinary POSIX rename can replace an existing empty directory.
    """
    platform_calls = {
        "darwin": ("renameatx_np", 0x00000004),  # RENAME_EXCL
        "linux": ("renameat2", 1),  # RENAME_NOREPLACE
    }
    if sys.platform not in platform_calls or not all(
        hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW")
    ):
        raise RuntimeError("Atomic no-replace directory publication is unavailable on this platform")
    function, rename_flag = platform_calls[sys.platform]
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = getattr(libc, function)
    except AttributeError:
        raise RuntimeError("Atomic no-replace directory publication is unavailable on this system") from None
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    stage_fd = os.open(stage.parent, flags)
    try:
        output_fd = os.open(output.parent, flags)
        try:
            original = os.stat(stage.name, dir_fd=stage_fd, follow_symlinks=False)
            if not stat.S_ISDIR(original.st_mode):
                raise RuntimeError("Temporary source stage changed during staging")
            if rename(stage_fd, os.fsencode(stage.name), output_fd, os.fsencode(output.name), rename_flag) != 0:
                err = ctypes.get_errno()
                if err in (errno.EEXIST, errno.ENOTEMPTY):
                    raise ValueError("Output path must not already exist")
                raise OSError(err, "Atomic no-replace directory publication failed", str(output))
            published = os.stat(output.name, dir_fd=output_fd, follow_symlinks=False)
            # Detect a swapped stage or output after publication; never remove it.
            if (published.st_dev, published.st_ino) != (original.st_dev, original.st_ino):
                raise RuntimeError("Published output changed during staging; inspect it before use")
            parent = os.stat(output.parent, follow_symlinks=False)
            parent_fd = os.fstat(output_fd)
            if (parent.st_dev, parent.st_ino) != (parent_fd.st_dev, parent_fd.st_ino):
                raise RuntimeError("Output parent changed during staging; inspect the published directory before use")
        finally:
            os.close(output_fd)
    finally:
        os.close(stage_fd)


def prepare(root, output, version):
    if not re.fullmatch(r"0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-(alpha|beta|rc)\.[1-9][0-9]*", version):
        raise ValueError("Use an experimental version such as 0.1.0-alpha.1")
    require_repository_root(root)
    if git(root, "status", "--porcelain", "--untracked-files=normal"):
        raise ValueError("Commit or remove source changes before staging a candidate")
    if output.exists() or output.is_symlink():
        raise ValueError("Output path must not already exist")
    # Resolve HEAD once: a concurrent branch update must not cause the manifest
    # to identify a different revision than the source that was archived.
    commit = git(root, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    tree = git(root, "rev-parse", "--verify", f"{commit}^{{tree}}").decode().strip()
    prefix = f"toolify-{version}/"
    archive = git(root, "archive", "--format=tar", f"--prefix={prefix}", commit)
    pins = {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar.getmembers():
            relative = member.name.removeprefix(prefix).rstrip("/")
            parts = Path(relative).parts
            if member.issym() or member.islnk() or member.isdev():
                raise ValueError(f"Unsupported archive entry: {relative}")
            if any(p in {".git", ".state", "work", "outputs", ".."} for p in parts):
                raise ValueError(f"Private or unsafe archive path: {relative}")
            if any((p == ".env" or p.startswith(".env.")) and p != ".env.example" for p in parts):
                raise ValueError(f"Private or unsafe archive path: {relative}")
            if member.isfile() and (relative in {"go.mod", "go.sum", ".go-version"} or relative.endswith("requirements.lock")):
                pins[relative] = hashlib.sha256(tar.extractfile(member).read()).hexdigest()
    # Reject an already symlinked immediate parent before creating a temporary
    # stage through it. Recheck after mkdir for a concurrently created parent;
    # publish_directory still performs descriptor-based final checks.
    if output.parent.is_symlink():
        raise ValueError("Output parent must not be a symlink")
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.parent.is_symlink():
        raise ValueError("Output parent must not be a symlink")
    with tempfile.TemporaryDirectory(prefix=".release-stage-", dir=output.parent) as temporary:
        stage = Path(temporary) / "candidate"
        stage.mkdir()
        name = f"toolify-{version}-source.tar.gz"
        with (stage / name).open("wb") as stream:
            with gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as compressed:
                compressed.write(archive)
        manifest = {
            "schema_version": 1, "version": version, "source_commit": commit, "source_tree": tree,
            "distribution": "source-only", "experimental": True,
            "dependency_pin_sha256": pins,
            "coverage": "See docs/support.md and candidate-specific CI; packaging is not runtime certification.",
            "bundled_external_runtimes": [], "published": False,
        }
        (stage / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        checksums = []
        for path in sorted(stage.iterdir()):
            checksums.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n")
        (stage / "SHA256SUMS").write_text("".join(checksums))
        publish_directory(stage, output)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = prepare(ROOT, args.output.absolute(), args.version)
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
