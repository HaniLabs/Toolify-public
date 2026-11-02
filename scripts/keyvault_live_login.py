#!/usr/bin/env python3
"""Operator-driven real Keyvault check against the dedicated local fixture.

Uses the running private product service, never imports a browser profile or
approves Cua requests. The continue stage requires explicit local approval.
Private configuration and receipts stay in an operator-supplied state directory
outside the source tree.
"""
import argparse
import json
import os
import pathlib
import re
import uuid
import urllib.request

from client import ROOT, call
from private_permissions import read_private_token, validate_private_state

HOME = None
RECEIPT = None
ORIGIN = None


def loopback_origin(value):
    match = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})", value)
    if not match or int(match.group(1)) > 65535:
        raise argparse.ArgumentTypeError("must be http://127.0.0.1:<valid-port>")
    return value


def save(value):
    temporary = RECEIPT.with_suffix(".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(RECEIPT)


def fresh_fixture_ids():
    """Return collision-resistant, clearly synthetic identifiers for one run."""
    suffix = uuid.uuid4().hex
    return {
        "account_id": "synthetic-fixture-account-" + suffix,
        "environment_id": "synthetic-fixture-environment-" + suffix,
        "profile": "synthetic-fixture-profile-" + suffix,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=["prepare", "reopen", "request", "continue", "identity", "status", "stop"])
    parser.add_argument("--service-url", required=True, type=loopback_origin, help="Private product service URL on loopback")
    parser.add_argument("--fixture-origin", required=True, type=loopback_origin, help="Dedicated local fixture origin")
    parser.add_argument("--state-dir", required=True, type=pathlib.Path, help="Private operator state directory (outside the source tree)")
    parser.add_argument("--owner-token-file", required=True, type=pathlib.Path, help="Owner token file outside the source tree")
    parser.add_argument("--approved-in-cua", action="store_true", help="Use only after completing approval for this exact request in Cua")
    args = parser.parse_args()
    os.umask(0o077)
    global HOME, RECEIPT, ORIGIN
    try:
        HOME, token_file = validate_private_state(args.state_dir.expanduser(), args.owner_token_file.expanduser())
    except (OSError, ValueError) as error:
        parser.error(str(error))
    resolved_home, resolved_token = HOME.resolve(), token_file.resolve()
    if resolved_home == ROOT or ROOT in resolved_home.parents or resolved_token == ROOT or ROOT in resolved_token.parents:
        parser.error("state directory and owner token file must be outside the source tree")
    try:
        token = read_private_token(token_file)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if not token:
        parser.error("owner token file is empty")
    RECEIPT = HOME / "login-run.json"
    ORIGIN = args.fixture_origin
    os.environ["WORKFLOW_URL"] = args.service_url
    os.environ["WORKFLOW_TOKEN"] = token
    origin = ORIGIN
    if args.stage == "prepare":
        if RECEIPT.exists():
            raise SystemExit("Existing login-run.json retained; inspect status instead of recreating the attempt.")
        identifiers = fresh_fixture_ids()
        account, environment = identifiers["account_id"], identifiers["environment_id"]
        call("environment.put", id=environment, kind="browser", browser_runtime="spaces", profile=identifiers["profile"], origins=[origin], http_rules=[{
            "id": "catalog.lookup", "url": origin + "/private/catalog", "method": "GET", "network": "loopback", "read_only": True, "auth": True,
            "query": {"q": {"required": True, "max_bytes": 200}}, "max_calls": 1, "max_response_bytes": 65536,
        }])
        call("account.put", id=account, environment_id=environment, principals=[], expected_identity="fixture-alice", identity_url=origin + "/api/whoami", sign_in_url=origin + "/login", credential_mode="scoped-cookie", cookie_policy={
            "cookies": [{"name": "fixture_session", "domain": "127.0.0.1", "path": "/"}], "identity_claim": ["identity"], "lifetime_seconds": 600,
        })
        receipt = {"account_id": account, "origin": origin, "service_url": args.service_url, "stage": "configured"}
        save(receipt)
        receipt["run_id"] = call("capture.start", account_id=account)["run_id"]
        receipt["stage"] = "capturing"
        save(receipt)
        call("capture.action", account_id=account, run_id=receipt["run_id"], tool="browser_navigate", arguments={"url": origin + "/login"})
        snapshot = call("capture.action", account_id=account, run_id=receipt["run_id"], tool="get_browser_state", arguments={"snapshot_format": "semantic_v2"})
        receipt["initial_evidence"] = snapshot["evidence_ref"]
        receipt["stage"] = "prepared"
        save(receipt)
        print(json.dumps({"stage": receipt["stage"], "run_id": receipt["run_id"], "account_id": account}))
        return
    receipt = json.loads(RECEIPT.read_text())
    try:
        retained_origin = loopback_origin(receipt["origin"])
    except (KeyError, argparse.ArgumentTypeError, TypeError) as error:
        raise SystemExit("Retained receipt has no valid loopback fixture origin; refusing to continue.") from error
    if retained_origin != origin:
        raise SystemExit("Supplied fixture origin does not match the retained receipt; refusing to continue.")
    origin = retained_origin
    if receipt.get("service_url") != args.service_url:
        raise SystemExit("Supplied service URL does not match the retained receipt; refusing to continue.")
    scope = {key: receipt[key] for key in ("account_id", "run_id")}
    status = call("auth.login.get", **scope)
    if args.stage == "reopen":
        # Reopen only a closed capture that never submitted a credential request.
        # Existing uncertain/submitted attempts require their own reconciliation.
        previous = call("capture.get", **scope)
        if status["phase"] != "none" or status["submitted"] or previous["state"] not in ("completed", "failed", "interrupted"):
            raise SystemExit("Reopen requires a closed capture with no submitted login attempt.")
        if previous.get("cleanup_error") and not previous.get("cleanup_verification"):
            raise SystemExit("Verify the previous capture's cleanup before reopening its profile.")
        if not call("keyvault.check")["requests_ready"]:
            raise SystemExit("The existing provider must be ready before reopening.")
        archive = HOME / ("login-run-" + scope["run_id"] + ".json")
        if not archive.exists():
            with archive.open("x") as output:
                json.dump({"receipt": receipt, "capture": previous, "login": status}, output, indent=2)
                output.write("\n")
        new_run = call("capture.start", account_id=scope["account_id"])["run_id"]
        receipt = {"account_id": scope["account_id"], "origin": origin, "service_url": args.service_url,
                   "run_id": new_run, "previous_run": scope["run_id"], "stage": "capturing"}
        save(receipt)
        scope["run_id"] = new_run
        call("capture.action", **scope, tool="browser_navigate", arguments={"url": origin + "/login"})
        snapshot = call("capture.action", **scope, tool="get_browser_state", arguments={"snapshot_format": "semantic_v2"})
        receipt["initial_evidence"] = snapshot["evidence_ref"]
        receipt["stage"] = "prepared"
        status = call("auth.login.get", **scope)
    if args.stage == "request":
        if status["phase"] != "none":
            raise SystemExit("An attempt already exists; inspect status. This script never repeats a login request.")
        account = call("account.get", account_id=scope["account_id"])["account"]
        status = call("auth.login.request", **scope, expected_revision=account["revision"])
    elif args.stage == "continue":
        if not args.approved_in_cua or status["phase"] != "awaiting-approval":
            raise SystemExit("Complete this request's Cua approval, then use continue --approved-in-cua. No automatic approval or retry.")
        account = call("account.get", account_id=scope["account_id"])["account"]
        status = call("auth.login.continue", **scope, expected_revision=account["revision"], attempt_id=status["attempt_id"], approved_in_cua=True)
    elif args.stage == "identity":
        if status["phase"] != "filled-unverified":
            raise SystemExit("Real provider fill must complete before independent identity verification.")
        call("auth.handoff", **scope)
        status = call("auth.login.get", **scope)
        if status["phase"] != "identity-verified" or not status["identity_verified"]:
            raise RuntimeError("Independent account identity was not verified")
        with urllib.request.urlopen(origin + "/fixture/status", timeout=3) as response:
            receipt["fixture_counts_at_identity"] = json.load(response)
    elif args.stage == "stop":
        receipt["coverage"] = call("capture.stop", **scope)
        status = call("auth.login.get", **scope)
    receipt["login"] = status
    save(receipt)
    print(json.dumps(status, indent=2))


if __name__ == "__main__":
    main()
