"""Exercise smoke-test process ownership and cleanup with a fake coordinator."""
import importlib.util
import http.server
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location(
    "source_install", Path(__file__).resolve().parents[1] / "verify_source_install.py"
)
smoke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(smoke)


FAKE = r'''#!/usr/bin/env python3
import http.server, json, os, pathlib, platform, signal, sys, time
audit = pathlib.Path(os.environ["SMOKE_FAKE_AUDIT"])
def log(value):
    with audit.open("a") as output:
        output.write(value + "\n")
args = sys.argv[1:]
if any(os.environ.get(k) for k in ("WORKFLOW_TOKEN", "WORKFLOW_URL", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")):
    log("unexpected environment")
    sys.exit(3)
state = pathlib.Path(args[args.index("--state") + 1])
if args[0] == "serve":
    if os.environ.get("SMOKE_FAKE_START_DELAY"):
        time.sleep(float(os.environ["SMOKE_FAKE_START_DELAY"]))
    state.mkdir()
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            size = int(self.headers.get("Content-Length", "0"))
            request = json.loads(self.rfile.read(size))
            if self.path != "/v1/call" or request != {"operation": "capabilities", "arguments": {}} or self.headers.get("Authorization") != "Bearer synthetic-owner-token":
                self.send_error(403)
                return
            log("http")
            if os.environ.get("SMOKE_FAKE_REDIRECT"):
                self.send_response(302)
                self.send_header("Location", os.environ["SMOKE_FAKE_REDIRECT"])
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            response = json.dumps({"result": {"platform": platform.system().lower()}}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)
        def log_message(self, *_):
            pass
    listener = None
    if os.environ.get("SMOKE_FAKE_NO_LISTENER") != "1":
        address = args[args.index("--addr") + 1]
        host, port = address.rsplit(":", 1)
        listener = http.server.HTTPServer((host, int(port)), Handler)
        listener.timeout = .1
    running = True
    def shutdown(*_):
        global running
        log("stopped")
        running = False
    signal.signal(signal.SIGTERM, shutdown)
    (state / "owner.token").write_text("synthetic-owner-token")
    log("state=" + str(state))
    pathlib.Path(os.environ["SMOKE_FAKE_READY"]).touch()
    while running:
        if listener is None:
            time.sleep(.05)
        else:
            listener.handle_request()
    if listener is not None:
        listener.server_close()
    sys.exit(0)
if (state / "owner.token").read_text() != "synthetic-owner-token":
    sys.exit(4)
if args[0] == "call":
    log("cli")
    print(json.dumps({"platform": platform.system().lower()}))
elif args[0] == "mcp":
    log("mcp")
    rows = [json.loads(line) for line in sys.stdin]
    assert [r["method"] for r in rows] == ["initialize", "tools/list", "tools/call"]
    result = [
        {"serverInfo": {"name": "workflow-program"}},
        {"tools": [{"name": "capabilities"}]},
        {"isError": os.environ.get("SMOKE_FAKE_BAD_MCP") == "1", "content": [{"type": "text", "text": json.dumps({"platform": platform.system().lower()})}]},
    ]
    for index, item in enumerate(result, 1):
        print(json.dumps({"jsonrpc": "2.0", "id": index, "result": item}))
'''


class SourceInstallSmokeTests(unittest.TestCase):
    def _exercise(self, fail, no_listener=False, redirect=None, startup_delay=0, readiness_timeout=2):
        with tempfile.TemporaryDirectory(prefix="toolify-smoke-test-") as directory:
            root = Path(directory)
            binary = root / "fake-workflow"
            binary.write_text(FAKE)
            binary.chmod(0o700)
            audit = root / "audit"
            ready = root / "ready"
            values = {"SMOKE_FAKE_AUDIT": str(audit), "WORKFLOW_TOKEN": "do-not-forward",
                      "WORKFLOW_URL": "http://invalid.example", "HTTP_PROXY": "http://invalid.example",
                      "SMOKE_FAKE_READY": str(ready)}
            if fail:
                values["SMOKE_FAKE_BAD_MCP"] = "1"
            if no_listener:
                values["SMOKE_FAKE_NO_LISTENER"] = "1"
            if redirect:
                values["SMOKE_FAKE_REDIRECT"] = redirect
            if startup_delay:
                values["SMOKE_FAKE_START_DELAY"] = str(startup_delay)

            # Wait for the child to install its SIGTERM handler and create its
            # token before starting the bounded no-listener readiness window.
            # Slow process startup must not turn a cleanup test into a signal
            # race. The handshake itself has a separate bounded deadline.
            popen = subprocess.Popen
            def popen_with_ready(*args, **kwargs):
                child = popen(*args, **kwargs)
                command = args[0] if args else kwargs.get("args", ())
                if len(command) > 1 and command[1] == "serve":
                    deadline = time.monotonic() + 30
                    try:
                        while not ready.exists():
                            if child.poll() is not None:
                                raise AssertionError("fake coordinator exited before readiness handshake")
                            if time.monotonic() >= deadline:
                                raise AssertionError("fake coordinator readiness handshake timed out")
                            time.sleep(.01)
                    except BaseException:
                        if child.poll() is None:
                            child.kill()
                        child.wait(timeout=5)
                        raise
                return child

            with mock.patch.dict(os.environ, values, clear=True), mock.patch.object(smoke.subprocess, "Popen", side_effect=popen_with_ready):
                if no_listener or redirect:
                    with self.assertRaisesRegex(RuntimeError, "did not become ready"):
                        smoke.verify(binary, binary, readiness_timeout=readiness_timeout)
                elif fail:
                    with self.assertRaisesRegex(RuntimeError, "MCP capabilities call failed"):
                        smoke.verify(binary, binary)
                else:
                    result = smoke.verify(binary, binary)
                    self.assertEqual(result["status"], "passed")
                    self.assertNotIn("synthetic-owner-token", repr(result))
            lines = audit.read_text().splitlines()
            if redirect:
                self.assertEqual(lines[-1], "stopped")
                self.assertTrue(lines[1:-1] and all(line == "http" for line in lines[1:-1]))
            else:
                self.assertEqual(lines[1:], ["stopped"] if no_listener else ["http", "cli", "mcp", "stopped"])
            self.assertFalse(Path(lines[0].removeprefix("state=")).exists())

    def test_success_uses_private_temporary_state_and_cleans_up(self):
        self._exercise(False)

    def test_failure_still_stops_the_owned_coordinator_and_cleans_up(self):
        self._exercise(True)

    def test_canned_cli_and_mcp_without_listener_cannot_pass(self):
        self._exercise(False, no_listener=True)

    def test_delayed_fake_start_still_rejects_missing_listener_and_cleans_up(self):
        # Startup exceeds the no-listener readiness window; the handshake, not
        # a longer arbitrary sleep, establishes signal-handler readiness.
        self._exercise(False, no_listener=True, startup_delay=.8, readiness_timeout=.25)

    def test_http_redirect_does_not_forward_the_temporary_token(self):
        seen = []

        class Sink(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                seen.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()
            do_GET = do_POST
            def log_message(self, *_):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Sink)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            self._exercise(False, redirect=f"http://127.0.0.1:{server.server_port}/capture")
            self.assertEqual(seen, [])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    unittest.main()
