#!/usr/bin/env python3
"""Real owned Cua/console check with synthetic refusal, no Keyvault request."""
import datetime
import hashlib
import json
import os
import pathlib
import subprocess
import uuid
import argparse

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cua-cli", type=pathlib.Path, required=True, help="operator-selected Cua executable")
    parser.add_argument("--cua-home", type=pathlib.Path, required=True, help="operator-selected Cua home")
    parser.add_argument("--monitor-pid", type=int, required=True, help="PID to monitor; it is not tied to the test-owned HTTP server")
    parser.add_argument("--monitor-file", type=pathlib.Path, action="append", required=True, help="file to hash before and after; repeat for all protected files")
    args = parser.parse_args()
    if args.monitor_pid <= 0:
        parser.error("--monitor-pid must be a positive PID")
    try:
        cli = args.cua_cli.expanduser().resolve(strict=True)
        home = args.cua_home.expanduser().resolve(strict=True)
        files = [p.expanduser().resolve(strict=True) for p in args.monitor_file]
    except OSError as error:
        parser.error(f"operator-supplied path does not exist: {error.filename}")
    if not cli.is_file() or not home.is_dir() or any(not p.is_file() for p in files):
        parser.error("Cua executable, Cua home, and monitored files must have the expected file types")
    try:
        process_birth = subprocess.check_output(["ps", "-p", str(args.monitor_pid), "-o", "lstart="], text=True).strip()
    except subprocess.CalledProcessError:
        parser.error("operator-supplied monitored PID is not running")
    if not process_birth:
        parser.error("operator-supplied monitored PID is not running")
    console_output = ROOT / "outputs/site-login-diagnostics-console.json"
    runtime_output = ROOT / "outputs/site-login-diagnostics-runtime.json"
    if console_output.exists() or runtime_output.exists():
        parser.error("refusing to overwrite existing diagnostics output; move it aside before running")
    os.umask(0o077)
    scratch = ROOT / "work" / ("login-diagnostics-check-" + uuid.uuid4().hex[:10])
    scratch.mkdir(mode=0o700)
    config = scratch / "config.json"
    config.write_text(json.dumps({"CLI": str(cli), "Runtime": str(cli.with_name("cua-spacesd")), "Home": str(home)}))
    provider_env = {k: v for k, v in os.environ.items() if not k.startswith("CUA_") and k not in ("WORKFLOW_URL", "WORKFLOW_TOKEN")}
    provider_env.update(CUA_HOME=str(home), CUA_SPACES_CLI=str(cli), CUA_TELEMETRY="0")

    def sha(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def provider_status():
        result = subprocess.run([str(cli), "--json", "keyvault", "status"], cwd=ROOT, env=provider_env, capture_output=True, check=True, timeout=10)
        data = json.loads(result.stdout)
        return {key: data[key] for key in ("version", "initialized", "unlocked", "disabled", "server_verified", "caller_first_party", "items", "pending")}

    baseline = {str(path): sha(path) for path in files}
    before = provider_status()
    assert before["server_verified"] and before["caller_first_party"]
    report = {"status": "running", "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "scope": "Real Cua owned browser and test-owned console/HTTP server with synthetic provider refusal. The separately selected monitored PID is not tied to the test-owned server. No actual Keyvault request, approval or password delivery.", "checks": {}}
    env = dict({k: v for k, v in os.environ.items() if k not in ("WORKFLOW_URL", "WORKFLOW_TOKEN")}, GOMODCACHE=str(ROOT / "work/go-mod-cache"), WORKFLOW_TEST_SITE_LOGIN_DIAGNOSTICS="1", WORKFLOW_SPACES_BROWSER_CONFIG=str(config))
    try:
        with (scratch / "test.log").open("w") as log:
            result = subprocess.run([str(ROOT / "work/tools/go/bin/go"), "test", "-race", "./internal/service", "-run", "^TestSiteLoginDiagnosticConsole$", "-count=1", "-v"], cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=210)
        assert result.returncode == 0, "Cua console check failed; private test log: " + str(scratch / "test.log")
        console = json.loads(console_output.read_text())
        assert console["status"] == "passed" and all(console["checks"].values())
        report["checks"].update(console["checks"])
        report["checks"]["monitored_files_preserved"] = all(sha(pathlib.Path(path)) == digest for path, digest in baseline.items())
        report["checks"]["specified_process_preserved"] = subprocess.check_output(["ps", "-p", str(args.monitor_pid), "-o", "lstart="], text=True).strip() == process_birth
        report["checks"]["provider_metadata_preserved"] = provider_status() == before
        report["provider"] = before
        assert all(report["checks"].values())
        report["status"] = "passed"
    finally:
        if report["status"] != "passed":
            report["status"] = "failed"
        report["finished_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with runtime_output.open("x") as output:
            output.write(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "checks": len(report["checks"])}))


if __name__ == "__main__":
    main()
