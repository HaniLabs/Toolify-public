#!/usr/bin/env python3
"""Smoke-test an extracted coordinator using only a fresh temporary state."""

import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _clean_environment():
    env = dict(os.environ)
    # Do not accidentally use an existing installation's token or a proxy.
    for key in ("WORKFLOW_TOKEN", "WORKFLOW_URL", "HTTP_PROXY", "HTTPS_PROXY",
                "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env.pop(key, None)
    return env


def _executable(value):
    found = shutil.which(str(value))
    if not found:
        raise ValueError("A runnable coordinator and Go compiler are required")
    return str(Path(found).resolve(strict=True))


def verify(binary, go, readiness_timeout=30):
    binary, go = _executable(binary), _executable(go)
    env = _clean_environment()
    with tempfile.TemporaryDirectory(prefix="toolify-source-smoke-") as tmp:
        state = Path(tmp) / "state"  # The coordinator creates this new state.
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        address = f"127.0.0.1:{port}"
        url = f"http://{address}"
        # This path is deliberately absent; no Cua process is started.
        missing_cua = str(Path(tmp) / "no-cua")
        process = subprocess.Popen(
            [binary, "serve", "--state", str(state), "--addr", address,
             "--go", go, "--cua", missing_cua],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + readiness_timeout
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError("Test-owned coordinator exited before readiness")
                if (state / "owner.token").is_file():
                    try:
                        # Use only the token created in this fresh temporary state.
                        token = (state / "owner.token").read_text().strip()
                        if not token:
                            raise ValueError("Temporary owner token is empty")
                        request = urllib.request.Request(
                            url + "/v1/call",
                            data=json.dumps({"operation": "capabilities", "arguments": {}}).encode(),
                            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
                        )
                        with opener.open(request, timeout=2) as response:
                            payload = response.read((1 << 20) + 1)
                        if len(payload) > 1 << 20:
                            raise RuntimeError("HTTP capabilities exceeded the response limit")
                        document = json.loads(payload)
                        direct = document.get("result") if isinstance(document, dict) else None
                        if not isinstance(direct, dict) or direct.get("platform") != platform.system().lower():
                            raise RuntimeError("HTTP capabilities reported an unexpected platform")
                        break
                    except (OSError, ValueError, urllib.error.URLError):
                        pass
                time.sleep(0.1)
            else:
                raise RuntimeError("Test-owned coordinator did not become ready")
            if process.poll() is not None:
                raise RuntimeError("Test-owned coordinator exited during the HTTP check")

            command = subprocess.run(
                [binary, "call", "--state", str(state), "--url", url, "capabilities"],
                input="{}", text=True, capture_output=True, env=env, timeout=30, check=True,
            )
            capabilities = json.loads(command.stdout)
            if not isinstance(capabilities, dict) or capabilities.get("platform") != direct["platform"]:
                raise RuntimeError("CLI capabilities reported an unexpected platform")
            if process.poll() is not None:
                raise RuntimeError("Test-owned coordinator exited during the CLI check")

            requests = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                    "protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "source-install-smoke", "version": "1"}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "capabilities", "arguments": {}}},
            ]
            reply = subprocess.run(
                [binary, "mcp", "--state", str(state), "--url", url],
                input="".join(json.dumps(row) + "\n" for row in requests), text=True,
                capture_output=True, env=env, timeout=30, check=True,
            )
            rows = [json.loads(line) for line in reply.stdout.splitlines()]
            if len(rows) != 3 or [row.get("id") for row in rows] != [1, 2, 3]:
                raise RuntimeError("MCP returned unexpected responses")
            if rows[0].get("result", {}).get("serverInfo", {}).get("name") != "workflow-program":
                raise RuntimeError("MCP initialization failed")
            if not any(tool.get("name") == "capabilities" for tool in rows[1].get("result", {}).get("tools", [])):
                raise RuntimeError("MCP capabilities tool was not listed")
            call = rows[2].get("result", {})
            content = call.get("content", [])
            if call.get("isError") is not False or not content or content[0].get("type") != "text":
                raise RuntimeError("MCP capabilities call failed")
            mcp_capabilities = json.loads(content[0].get("text", ""))
            if not isinstance(mcp_capabilities, dict) or mcp_capabilities.get("platform") != capabilities["platform"]:
                raise RuntimeError("MCP capabilities reported an unexpected platform")
            if process.poll() is not None:
                raise RuntimeError("Test-owned coordinator exited during the MCP check")
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
            try:
                code = process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise RuntimeError("Test-owned coordinator did not stop gracefully") from None
            if code != 0:
                raise RuntimeError(f"Test-owned coordinator exited with status {code}")
    return {
        "status": "passed",
        "platform": platform.system(),
        "architecture": platform.machine(),
        "checks": ["fresh temporary state", "authenticated HTTP capabilities", "CLI capabilities", "MCP initialize/list/capabilities", "coordinator shutdown"],
        "scope": "Headless coordinator only; no Cua, browser, saved-code sandbox, provider or fresh-machine provisioning certification.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="Built coordinator from the extracted source")
    parser.add_argument("--go", default="go", help="Go compiler executable")
    args = parser.parse_args()
    print(json.dumps(verify(args.binary, args.go), indent=2))


if __name__ == "__main__":
    main()
