#!/usr/bin/env python3
"""Verify the internal Linux runner in an existing Cua Space, including race.

Requires Go, a C compiler, Bubblewrap and unprivileged user namespaces in the
guest, plus sudo for a transient systemd test unit with cgroup delegation.
Does not create/delete Spaces, change package sources or install tools.
Copies the sandbox and pinned cached dependencies. --runner additionally tests
the workflow manager and brokers and cross-compiles a real coordinator test.
"""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import tarfile
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", action="store_true", help="Also verify workflow builds, policy brokers and all execution modes")
    parser.add_argument("--space", required=True)
    parser.add_argument("--daemon", required=True)
    args = parser.parse_args()
    dependency = ROOT / "work/go-mod-cache/golang.org/x/sys@v0.49.0"
    if not (dependency / "go.mod").is_file():
        raise SystemExit("Pinned x/sys v0.49.0 source must already be downloaded")
    env = dict(os.environ, CUA_HOME=str(ROOT / "work/cua-spaces"), CUA_TELEMETRY="0")
    cli = str(ROOT / "work/cua-cli/bin/cua")
    guest = "/tmp/linux-example-sandbox-" + uuid.uuid4().hex
    outputs = ROOT / "outputs"
    outputs.mkdir(exist_ok=True)

    def cua(*arguments):
        return subprocess.run([cli, "sb", *arguments, "--daemon", args.daemon],
                              env=env, cwd=ROOT, text=True, capture_output=True, timeout=120)

    def execute(command):
        return subprocess.run([cli, "sb", "exec", args.space, "--daemon", args.daemon,
                               "--timeout", "900", "--", command], env=env, cwd=ROOT, text=True,
                              capture_output=True, timeout=930)

    with tempfile.TemporaryDirectory(prefix="linux-sandbox-", dir=ROOT / "work") as temporary:
        staging = Path(temporary)
        module = staging / "go.mod"
        module.write_text("module github.com/HaniLabs/Toolify-sanitized-review\n\ngo 1.26.0\n\n"
                          "require golang.org/x/sys v0.49.0\n"
                          "replace golang.org/x/sys => ./sys\n" +
                          ("require golang.org/x/net v0.61.0\nreplace golang.org/x/net => ./net\n" if args.runner else ""))
        coordinator = staging / "coordinator.test"
        if args.runner:
            architecture = execute("uname -m")
            if architecture.returncode or architecture.stdout.strip() not in ("aarch64", "x86_64"):
                raise SystemExit("Supported Linux guest architecture was not observed")
            goarch = {"aarch64": "arm64", "x86_64": "amd64"}[architecture.stdout.strip()]
            build_env = dict(env, GOOS="linux", GOARCH=goarch, CGO_ENABLED="0",
                             GOMODCACHE=str(ROOT / "work/go-mod-cache"),
                             GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off")
            subprocess.run([str(ROOT / "work/tools/go/bin/go"), "test", "-c", "-o",
                            str(coordinator), "./internal/service"], cwd=ROOT,
                           env=build_env, check=True, timeout=120)
        archive = staging / "source.tar.gz"
        # Module caches are read-only on the host. Make only the copied archive
        # entries owner-writable so guest cleanup can remove their directories.
        def guest_mode(info):
            info.mode |= 0o700 if info.isdir() else 0o600
            return info

        with tarfile.open(archive, "w:gz") as bundle:
            bundle.add(module, arcname="go.mod")
            if args.runner:
                bundle.add(coordinator, arcname="coordinator.test")
            packages = ["linuxsandbox"]
            if args.runner:
                packages += ["workflow", "broker", "brokerlisten", "nativebroker", "evidence", "storage", "jsonvalue", "jsoncontract", "language"]
                bundle.add(ROOT / "work/go-mod-cache/golang.org/x/net@v0.61.0", arcname="net", filter=guest_mode)
            for package in packages:
                bundle.add(ROOT / "internal" / package, arcname="internal/" + package)
            bundle.add(dependency, arcname="sys", filter=guest_mode)
        upload = cua("cp", str(archive), args.space + ":" + guest + ".tar.gz")
        if upload.returncode:
            raise SystemExit(upload.stderr or upload.stdout)
        q = shlex.quote(guest)
        test_packages = " ".join("./internal/" + package for package in packages)
        coordinator_command = ('WORKFLOW_TEST_GO="$(command -v go)" WORKFLOW_LINUX_SANDBOX_TEST=1 ./coordinator.test -test.v -test.run=TestLinuxService' if args.runner else "")
        workflow_env = 'WORKFLOW_TEST_GO="$(command -v go)"' if args.runner else ""
        # The unique directory and archive contain only this verifier's files.
        command = f"""set -eu
mkdir -m 700 {q}
trap 'rm -rf {q}; rm -f {q}.tar.gz' EXIT
tar -xzf {q}.tar.gz -C {q}
cd {q}
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
uname -srmo
go version
/usr/bin/bwrap --version
CGO_ENABLED=0 go test -c -o "$PWD/helper" ./internal/linuxsandbox
WORKFLOW_LINUX_SANDBOX_TEST=1 "$PWD/helper" -test.v
CGO_ENABLED=1 WORKFLOW_LINUX_SANDBOX_TEST=1 WORKFLOW_LINUX_SANDBOX_HELPER="$PWD/helper" {workflow_env} go test -race -p 1 -count=1 -timeout=14m -v {test_packages}
go vet {test_packages}
{coordinator_command}
python3 -c 'import os,pathlib; root=pathlib.Path(os.environ["WORKFLOW_LINUX_CGROUP_ROOT"]); assert not [p for p in root.iterdir() if p.is_dir() and p.name.startswith("workflow-")], "execution cgroup leaked"'
"""
        delegated = ("import os,pathlib\n"
                     "root=pathlib.Path('/sys/fs/cgroup'+pathlib.Path('/proc/self/cgroup').read_text().strip().split(':',2)[2])\n"
                     "(root/'supervisor').mkdir()\n"
                     "(root/'supervisor/cgroup.procs').write_text(str(os.getpid()))\n"
                     "(root/'cgroup.subtree_control').write_text('+memory +pids')\n"
                     "os.environ['WORKFLOW_LINUX_CGROUP_ROOT']=str(root)\n"
                     "os.execv('/bin/sh',['/bin/sh','-c'," + repr(command) + "])\n")
        result = execute(shlex.join(["sudo", "systemd-run", "--wait", "--collect", "--pipe",
                                     "--unit=workflow-check-" + uuid.uuid4().hex[:16],
                                     "--property=Delegate=yes", "--uid=cua",
                                     "/usr/bin/python3", "-c", delegated]))
        prefix = "linux-runner" if args.runner else "linux-sandbox"
        log = outputs / (prefix + "-guest-verification.txt")
        log.write_text(result.stdout + result.stderr)
        summary = {"space": args.space, "exit_code": result.returncode,
                   "passed": result.returncode == 0, "log": str(log),
                   "scope": "workflow manager and brokers; native callbacks are controlled test adapters" if args.runner else "internal sandbox only",
                   "static_tests": result.returncode == 0,
                   "race_parent_with_static_child": result.returncode == 0,
                   "guest_vet": result.returncode == 0,
                   "coordinator_real_jobs": args.runner and result.returncode == 0}
        (outputs / (prefix + "-guest-verification.json")).write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary, indent=2))
        raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
