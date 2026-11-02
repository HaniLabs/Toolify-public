#!/usr/bin/env python3
"""Check generated state across real baseline/candidate processes, never live state."""
import argparse
from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
from offline_state_copy import copy_offline


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_digest(root):
    """Fingerprint generated backup paths, modes and bytes without reporting them."""
    if root.is_symlink() or not root.is_dir():
        raise RuntimeError("Invalid generated backup root")
    result = hashlib.sha256()
    result.update(stat.S_IMODE(root.stat().st_mode).to_bytes(4, "big"))
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise RuntimeError("Unsupported entry in generated backup")
        relative = path.relative_to(root).as_posix().encode()
        result.update(len(relative).to_bytes(8, "big"))
        result.update(relative)
        result.update(stat.S_IMODE(path.stat().st_mode).to_bytes(4, "big"))
        result.update(b"D" if path.is_dir() else b"F")
        if path.is_file():
            result.update(hashlib.sha256(path.read_bytes()).digest())
    return result.hexdigest()


@contextmanager
def service(binary, state, go, log):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    # The service must bind this exact port; a bind race fails, never reuses another service.
    with log.open("wb") as stream:
        process = subprocess.Popen([str(binary), "serve", "--state", str(state), "--addr", f"127.0.0.1:{port}", "--go", str(go), "--cua", "missing-cua"], stdout=stream, stderr=stream)
        try:
            deadline = time.monotonic() + 30
            while True:
                if process.poll() is not None:
                    raise RuntimeError("Test service exited before readiness")
                try:
                    token = (state / "owner.token").read_text().strip()
                    call(port, token, "capabilities", {})
                    break
                except (FileNotFoundError, urllib.error.URLError, TimeoutError):
                    if time.monotonic() > deadline:
                        raise RuntimeError("Test service readiness timed out") from None
                    time.sleep(.05)
            yield lambda operation, arguments: call(port, token, operation, arguments)
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
            try:
                code = process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise RuntimeError("Test service did not stop gracefully") from None
            if code != 0:
                raise RuntimeError(f"Test service exited with status {code}")


def call(port, token, operation, arguments):
    request = urllib.request.Request(f"http://127.0.0.1:{port}/v1/call", data=json.dumps({"operation": operation, "arguments": arguments}).encode(), headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    # No ambient proxy is allowed to receive the generated owner token.
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=5) as response:
        return json.load(response)["result"]


def snapshot(api, fixture):
    account = {"account_id": "release-fixture"}
    result = {
        "account": api("account.get", account),
        "workflow": api("workflow.get", dict(account, version_id=fixture["version_id"])),
        "artifact": api("evidence.artifact", dict(account, event_ref=fixture["event_ref"])),
    }
    if result["artifact"]["text"] != fixture["raw"]:
        raise RuntimeError("Protected artifact failed to decrypt correctly")
    if result["workflow"]["spec"]["evidence"] != [fixture["event_ref"]]:
        raise RuntimeError("Saved workflow lost its evidence reference")
    return comparable_snapshot(result)


def comparable_snapshot(result):
    """Exclude runtime-generated tool descriptions from the state comparison.

    The account view includes a catalog generated from the running binary's
    tool descriptions. Its operation IDs and all persisted account policy,
    workflow and evidence fields remain part of the comparison.
    """
    result = copy.deepcopy(result)
    operations = result["account"]["permission_catalog"]["operations"]
    for operation in operations:
        if not isinstance(operation.get("description"), str):
            raise RuntimeError("Permission catalog operation description is missing or invalid")
        del operation["description"]
    return result


def candidate_policies(state):
    """Read only the generated policy fields used by the downgrade probe."""
    stored = json.loads((state / "state.json").read_text())
    environments = stored["environments"]
    if not isinstance(environments, dict):
        raise RuntimeError("Generated state has invalid environments")
    result = {}
    for environment, field in (("release-new-link", "link_outcome"), ("release-new-json", "json_outcome")):
        value = environments.get(environment)
        if value is not None and not isinstance(value, dict):
            raise RuntimeError("Generated state has an invalid environment")
        result[field] = value.get(field) if value is not None else None
    return result


def policy_probe_result(expected, observed):
    """Classify this one probe without claiming general downgrade support."""
    fields = {"link_outcome", "json_outcome"}
    if set(expected) != fields or set(observed) != fields or any(not isinstance(value, dict) or not value for value in expected.values()):
        raise RuntimeError("Candidate policy fixture was not created")
    changed = sorted(name for name, value in expected.items() if observed.get(name) != value)
    return {
        "status": "incompatible" if changed else "not_established",
        "changed_or_missing_policy_fields": changed,
        "observation": "candidate policy changed or disappeared" if changed else "candidate policies were preserved in this probe",
        "direct_reverse_open_supported": False,
    }


def check_candidate_policy_fixture(expected, actual):
    """Require the candidate to have persisted the exact generated policies."""
    policy_probe_result(expected, expected)
    if actual != expected:
        raise RuntimeError("Candidate did not persist the requested policy fixture")


def probe_candidate_policies(before, candidate, backup, fixture, expected_snapshot, token_digest, go, root):
    # These environments contain generated public-loopback-free configuration
    # only. Neither browser nor external provider is launched.
    candidate_state = root / "candidate-state"
    shutil.copytree(backup, candidate_state)
    origin = "https://example.invalid"
    link_policy = {"page_url": origin + "/", "attribute": "data-test", "value": "headline", "count": 1}
    json_policy = {"endpoint": origin + "/api", "operation": "fixture.read", "fixed_query": {}, "input_query": {"q": "query"}, "projection": {"fields": {"value": {"path": ["value"]}}}}
    expected = {"link_outcome": link_policy, "json_outcome": json_policy}
    with service(candidate, candidate_state, go, root / "candidate-policy.log") as api:
        api("environment.put", {
            "id": "release-new-link", "kind": "browser", "origins": [origin],
            "link_outcome": link_policy,
        })
        api("environment.put", {
            "id": "release-new-json", "kind": "browser", "origins": [origin],
            "http_rules": [{"id": "fixture.read", "url": origin + "/api", "method": "GET", "network": "public", "read_only": True, "auth": False, "max_calls": 1, "max_response_bytes": 1024, "query": {"q": {"required": True, "max_bytes": 32}}}],
            "json_outcome": json_policy,
        })
        if snapshot(api, fixture) != expected_snapshot:
            raise RuntimeError("Candidate policy setup changed baseline fixture")
    check_candidate_policy_fixture(expected, candidate_policies(candidate_state))
    pristine = root / "candidate-backup"
    shutil.copytree(candidate_state, pristine)
    pristine_digest = tree_digest(pristine)
    reverse = root / "candidate-reverse-probe"
    shutil.copytree(pristine, reverse)
    try:
        with service(before, reverse, go, root / "candidate-reverse.log"):
            pass
        result = policy_probe_result(expected, candidate_policies(reverse))
    except Exception as error:
        # Startup failure alone does not establish that the baseline intentionally
        # refused unsupported state. An unreadable reverse-copy state likewise
        # does not establish its contents. Verify restoration before failing.
        result = {"status": "inconclusive", "changed_or_missing_policy_fields": [], "observation": "baseline probe did not complete", "direct_reverse_open_supported": False, "error_type": type(error).__name__[:80]}
    if tree_digest(pristine) != pristine_digest or digest(pristine / "owner.token") != token_digest:
        raise RuntimeError("Candidate backup changed during reverse-open probe")
    restored = root / "candidate-restored"
    shutil.copytree(pristine, restored)
    with service(candidate, restored, go, root / "candidate-restore.log") as api:
        if snapshot(api, fixture) != expected_snapshot:
            raise RuntimeError("Candidate backup restore changed baseline fixture")
    if candidate_policies(restored) != expected or digest(restored / "owner.token") != token_digest:
        raise RuntimeError("Candidate backup restore lost policy or owner token")
    result["untouched_candidate_backup_restore"] = "verified for generated fixture"
    return result


def verify(before, candidate, seed, go):
    with tempfile.TemporaryDirectory(prefix="toolify-release-check-") as temporary:
        root = Path(temporary)
        state = root / "state"
        fixture = json.loads(subprocess.check_output([str(seed), str(state)], env={k: v for k, v in os.environ.items() if k != "WORKFLOW_TOKEN"}))
        with service(before, state, go, root / "before.log") as api:
            expected = snapshot(api, fixture)
            try:
                copy_offline(state, root / "must-not-copy-running")
            except RuntimeError as error:
                if "stop the service" not in str(error):
                    raise
            else:
                raise RuntimeError("Offline copy accepted a running coordinator")
            if (root / "must-not-copy-running").exists():
                raise RuntimeError("Offline copy created output for a running coordinator")
        token_digest = digest(state / "owner.token")
        backup = root / "backup"
        copy_offline(state, backup)
        for name, binary in (("upgrade", candidate), ("reverse-open", before)):
            with service(binary, state, go, root / f"{name}.log") as api:
                if snapshot(api, fixture) != expected:
                    raise RuntimeError(f"Generated state changed during {name}")
            if digest(state / "owner.token") != token_digest:
                raise RuntimeError(f"Owner token changed during {name}")
        restored = root / "restored"
        copy_offline(backup, restored)
        with service(before, restored, go, root / "restore.log") as api:
            if snapshot(api, fixture) != expected:
                raise RuntimeError("Backup restore changed generated state")
        if digest(restored / "owner.token") != token_digest:
            raise RuntimeError("Backup restore changed the owner token")
        candidate_reverse = probe_candidate_policies(before, candidate, backup, fixture, expected, token_digest, go, root)
    status = "inconclusive" if candidate_reverse["status"] == "inconclusive" else "limited"
    return {"status": status, "baseline_generated_state_rehearsal": "passed", "candidate_state_reverse_open": candidate_reverse, "platform": platform.system(), "architecture": platform.machine(), "before_sha256": digest(before), "candidate_sha256": digest(candidate), "checks": ["fresh generated state", "account and environment preservation", "saved unbuilt workflow and evidence reference", "encrypted artifact decryption", "owner token preservation", "candidate upgrade", "baseline reverse-open of baseline-generated state", "offline copy refused running coordinator", "offline backup restore"], "limits": "Synthetic state only; a zero exit status is not general upgrade or downgrade certification. No live profile, validated workflow execution, provider, external Cua runtime, or schema migration certification."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("before", "candidate", "seed", "go"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--baseline-kind", choices=("self", "ancestor"), help="Scope selected by the independent source-line rehearsal")
    args = parser.parse_args()
    result = verify(*(getattr(args, name).resolve(strict=True) for name in ("before", "candidate", "seed", "go")))
    if args.baseline_kind:
        result["baseline_kind"] = args.baseline_kind
        result["baseline_scope"] = (
            "First-source self-rehearsal; does not test a prior version or earlier private deployment."
            if args.baseline_kind == "self" else
            "Reviewed ancestor in this source line; does not certify earlier private deployments or general downgrade compatibility."
        )
    print(json.dumps(result, indent=2))
    if result["status"] == "inconclusive":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
