#!/usr/bin/env python3
"""Run a locally promoted workflow and print its completed output."""

import argparse
import http.client
import ipaddress
import json
import math
import pathlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_TIMEOUT_SECONDS = 3600


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _local_endpoint(value):
    """Accept only an explicit HTTP URL whose literal IP is loopback."""
    try:
        parsed = urllib.parse.urlsplit(value)
        address = ipaddress.ip_address(parsed.hostname or "")
        port = parsed.port
    except (ValueError, TypeError):
        raise ValueError("--url must use a literal loopback IP and explicit port") from None
    if (
        parsed.scheme != "http"
        or not address.is_loopback
        or port is None
        or not 1 <= port <= 65535
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("--url must use a literal loopback IP and explicit port")
    return f"http://{parsed.netloc}"


def _call(endpoint, token, operation, arguments, request_timeout=15):
    body = json.dumps({"operation": operation, "arguments": arguments}).encode()
    request = urllib.request.Request(
        endpoint + "/v1/call",
        data=body,
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(request, timeout=request_timeout) as response:
            envelope = json.load(response)
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"Toolify returned HTTP {error.code}") from None
    except (http.client.HTTPException, urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        raise RuntimeError("Toolify request failed") from None
    if not isinstance(envelope, dict) or "result" not in envelope:
        raise RuntimeError("Toolify returned an invalid response")
    return envelope["result"]


def _run(endpoint, token, account, workflow, timeout, poll_interval=0.25):
    deadline = time.monotonic() + timeout
    job = _call(
        endpoint,
        token,
        "workflow.run",
        {"account_id": account, "workflow_name": workflow, "input": {}},
        request_timeout=min(15, timeout),
    )
    if not isinstance(job, dict) or not isinstance(job.get("id"), str):
        raise RuntimeError("workflow.run did not return a job")

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Timed out waiting for the workflow job")
        time.sleep(min(poll_interval, remaining))
        if time.monotonic() >= deadline:
            raise TimeoutError("Timed out waiting for the workflow job")
        current = _call(
            endpoint,
            token,
            "job.get",
            {"account_id": account, "job_id": job["id"]},
            request_timeout=min(15, max(0.1, deadline - time.monotonic())),
        )
        if not isinstance(current, dict) or not isinstance(current.get("state"), str):
            raise RuntimeError("job.get returned an invalid job")
        state = current["state"]
        if state == "completed":
            result = current.get("result")
            if not isinstance(result, dict) or "output" not in result:
                raise RuntimeError("Completed job did not contain output")
            return result["output"]
        if state in {"queued", "running", "suspended"}:
            continue
        raise RuntimeError(f"Workflow job ended in state: {state}")


def _parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="Toolify HTTP URL on a literal loopback IP")
    parser.add_argument("--token-file", required=True, type=pathlib.Path, help="File containing the bearer token")
    parser.add_argument("--account", required=True, help="Configured account identifier")
    parser.add_argument("--workflow", required=True, help="Name of a promoted workflow")
    parser.add_argument(
        "--timeout",
        type=float,
        default=300,
        help="Polling deadline in seconds (default: 300; maximum: 3600)",
    )
    return parser


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        endpoint = _local_endpoint(args.url)
        if not args.account.strip() or not args.workflow.strip():
            raise ValueError("--account and --workflow must not be empty")
        if not math.isfinite(args.timeout) or not 0 < args.timeout <= MAX_TIMEOUT_SECONDS:
            raise ValueError("--timeout must be a finite number greater than zero and at most 3600")
        token = args.token_file.read_text(encoding="utf-8").strip()
        if not token:
            raise ValueError("--token-file must contain a token")
        output = _run(endpoint, token, args.account, args.workflow, args.timeout)
        json.dump(output, sys.stdout, indent=2, ensure_ascii=False)
        sys.stdout.write("\n")
        return 0
    except (OSError, ValueError, RuntimeError, TimeoutError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
