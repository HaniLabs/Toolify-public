#!/usr/bin/env python3
"""Install the pinned macOS arm64 development runtime inside this checkout."""

import argparse
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
GO_VERSION = (ROOT / ".go-version").read_text().strip()
GO_ARCHIVE = f"go{GO_VERSION}.darwin-arm64.tar.gz"
GO_SHA256 = "dd3908cf20959d798c1e06ebe5b72213f0505ce01373b40ce3110975a6cd99c2"
BENCH_COMMIT = "88b4b63fdf36b611bbc00c287840e821b649c193"
BENCH_SHA256 = "ba3276b6840620a4048b4780312b50a15559074cbd39a23755370487b05d578b"
BENCH_LICENSE_SHA256 = "8e58dea3ed074859ef7cdf74f9eb3b51189dc3cd62080a3200ae40411ccf1182"
PYTHON_LOCK = Path("integrations/requirements.lock")
HASHED_PYTHON_LOCK = Path("integrations/macos-arm64-python312/requirements.lock")


def verify_digest(path, expected):
    if expected and hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise RuntimeError(f"Integrity mismatch: {path}")


def fetch(url, path, sha256=None, *, allow_existing=True):
    """Verify against an expected digest when supplied, then publish without replacement."""
    if path.is_symlink():
        raise RuntimeError(f"Refusing symlinked download target: {path}")
    if path.exists():
        if not allow_existing:
            raise RuntimeError(f"Download target appeared during bootstrap: {path}")
        verify_digest(path, sha256)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
    try:
        with urllib.request.urlopen(url, timeout=60) as response, temporary.open("wb") as output:
            shutil.copyfileobj(response, output)
        verify_digest(temporary, sha256)
        # A target created after the initial check belongs to another process.
        # Linking within the same directory atomically refuses replacement.
        try:
            os.link(temporary, path)
        except FileExistsError:
            raise RuntimeError(f"Download target appeared during bootstrap: {path}") from None
    finally:
        temporary.unlink(missing_ok=True)


def check_prerequisites():
    """Do not create directories, install packages or change permissions."""
    if sys.version_info < (3, 12):
        raise RuntimeError("Python 3.12 or newer is required")
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise RuntimeError(
            "This convenience bootstrap supports macOS arm64 only. "
            "Use make build for source development and docs/linux-host.md for Linux runtime setup."
        )
    subprocess.run(["xcrun", "--find", "clang"], check=True, capture_output=True)
    chrome = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    if not chrome.is_file():
        raise RuntimeError("Install Google Chrome in /Applications before the browser bootstrap")


def checked_pins(path, hashed):
    """Read only simple exact pins; fail closed on duplicates or lock drift."""
    pins = {}
    suffix = r"\s+--hash=sha256:[0-9a-f]{64}" if hashed else ""
    pattern = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9][A-Za-z0-9._+-]*)" + suffix)
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = pattern.fullmatch(line)
        if not match:
            raise RuntimeError(f"Unsupported requirement in {path}")
        name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
        if name in pins:
            raise RuntimeError(f"Duplicate requirement in {path}")
        pins[name] = match.group(2)
    if not pins:
        raise RuntimeError(f"Empty requirements lock: {path}")
    return pins


def check_hash_locked_prerequisites():
    """Bound the optional wheel-only mode before creating output."""
    if platform.system() != "Darwin" or platform.machine() != "arm64" or sys.version_info[:2] != (3, 12):
        raise RuntimeError("Hash-locked bootstrap requires macOS arm64 and Python 3.12")
    version = platform.mac_ver()[0]
    match = re.fullmatch(r"(\d+)(?:\.\d+)*", version)
    if not match or int(match.group(1)) < 14:
        raise RuntimeError("Hash-locked bootstrap requires macOS 14 or newer")
    if checked_pins(ROOT / PYTHON_LOCK, False) != checked_pins(ROOT / HASHED_PYTHON_LOCK, True):
        raise RuntimeError("Hash-locked Python requirements differ from the default pins; regenerate and validate the lock")


def isolated_python_environment():
    # Pip and Python options can redirect installation into an existing target
    # or inject imports. Keep ordinary proxy and TLS environment settings.
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith(("PIP_", "PYTHON"))}
    # Pip reads this setting even in --isolated mode and skips all config files.
    env["PIP_CONFIG_FILE"] = os.devnull
    return env


def install_python(venv, hash_locked):
    env = isolated_python_environment()
    command = [str(venv / "bin/python"), "-I", "-m", "pip", "--isolated", "--no-cache-dir", "install"]
    if hash_locked:
        command += ["--require-hashes", "--only-binary=:all:", "-r", str(ROOT / HASHED_PYTHON_LOCK)]
    else:
        command += ["-r", str(ROOT / PYTHON_LOCK)]
    subprocess.run(command, env=env, check=True)
    if hash_locked:
        subprocess.run([str(venv / "bin/python"), "-I", "-m", "pip", "--isolated", "check"], env=env, check=True)


def output_path(work_dir=None):
    return Path(work_dir).expanduser().absolute() if work_dir is not None else ROOT / "work"


def check_output_available(work):
    """Read-only preflight; install still claims the path atomically."""
    if work.exists() or work.is_symlink():
        raise RuntimeError(f"Bootstrap output already exists: {work}. Choose a new directory with --work-dir; existing files were not changed.")
    if not work.parent.is_dir():
        raise RuntimeError(f"Bootstrap output parent must already exist: {work.parent}")


def install(work_dir=None, *, hash_locked=False):
    check_prerequisites()
    if hash_locked:
        check_hash_locked_prerequisites()
    work = output_path(work_dir)
    check_output_available(work)
    # Claim the output as one new private directory. A second bootstrap cannot
    # reuse or mutate a prior venv, binary, cache, state, or partial install.
    try:
        work.mkdir(mode=0o700)
    except FileExistsError:
        raise RuntimeError(f"Bootstrap output already exists: {work}. Choose a new directory with --work-dir; existing files were not changed.") from None
    # Exclude generated fixtures and downloaded sources from root-module ./... walks.
    with (work / "go.mod").open("x") as marker:
        marker.write("module toolify.local/scratch\n\ngo 1.26.0\n")
    # Reserve each writable namespace inside the newly claimed output.
    for name in ("tools", "venv", "deps", "go-mod-cache", "go-build-cache", "bin"):
        (work / name).mkdir(mode=0o700)
    (work / "deps/cua-bench").mkdir(mode=0o700)
    archive = work / "tools" / GO_ARCHIVE
    fetch(f"https://go.dev/dl/{GO_ARCHIVE}", archive, GO_SHA256, allow_existing=False)
    go = work / "tools/go/bin/go"
    if (work / "tools/go").exists() or (work / "tools/go").is_symlink():
        raise RuntimeError("Go installation target appeared during bootstrap")
    with tarfile.open(archive) as bundle:
        bundle.extractall(work / "tools", filter="data")
    actual = subprocess.check_output([str(go), "version"], text=True).split()
    if len(actual) < 3 or actual[2] != f"go{GO_VERSION}":
        raise RuntimeError(f"Cached Go differs from .go-version: {' '.join(actual)}")

    venv = work / "venv"
    if any(venv.iterdir()):
        raise RuntimeError("Virtual environment target appeared during bootstrap")
    subprocess.run([sys.executable, "-I", "-m", "venv", str(venv)], env=isolated_python_environment(), check=True)
    install_python(venv, hash_locked)
    base = f"https://raw.githubusercontent.com/trycua/cua/{BENCH_COMMIT}/libs/cua-bench"
    fetch(f"{base}/cua_bench/tracing.py", work / "deps/cua-bench/tracing.py", BENCH_SHA256, allow_existing=False)
    fetch(f"{base}/LICENSE", work / "deps/cua-bench/LICENSE", BENCH_LICENSE_SHA256, allow_existing=False)
    env = dict(
        os.environ,
        GOMODCACHE=str(work / "go-mod-cache"),
        GOCACHE=str(work / "go-build-cache"),
        GOTOOLCHAIN="local",
        CGO_ENABLED="1",
    )
    subprocess.run([str(go), "mod", "download"], cwd=ROOT, env=env, check=True)
    binary = work / "bin/workflow"
    # Build to a private temporary name, then publish without replacing a file
    # another process may have created while the build was running.
    with tempfile.NamedTemporaryFile(prefix=".workflow-", dir=binary.parent, delete=False) as output:
        temporary = Path(output.name)
    try:
        subprocess.run([str(go), "build", "-trimpath", "-o", str(temporary), "./cmd/workflow"], cwd=ROOT, env=env, check=True)
        try:
            os.link(temporary, binary)
        except FileExistsError:
            raise RuntimeError(f"Binary target appeared during bootstrap: {binary}") from None
    finally:
        temporary.unlink(missing_ok=True)
    print(f"Built {binary}. See README.md for the service and controlled browser walkthrough.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check prerequisites without installing or writing files")
    parser.add_argument("--work-dir", type=Path, help="New output directory; defaults to ./work")
    parser.add_argument("--hash-locked", action="store_true", help="Use the experimental macOS arm64 Python 3.12 wheel hash lock")
    args = parser.parse_args()
    try:
        if args.check:
            check_prerequisites()
            if args.hash_locked:
                check_hash_locked_prerequisites()
            work = output_path(args.work_dir)
            check_output_available(work)
            print(f"Prerequisites available for Go {GO_VERSION}, Cua Driver and the controlled Chrome example. New output: {work}")
        else:
            install(args.work_dir, hash_locked=args.hash_locked)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Bootstrap failed: {error}\n")


if __name__ == "__main__":
    main()
