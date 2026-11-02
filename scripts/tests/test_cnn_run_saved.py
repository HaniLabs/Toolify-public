"""Synthetic loopback tests for the configurable saved-workflow runner."""

import contextlib
import http.server
import importlib.util
import io
import json
import pathlib
import tempfile
import threading
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[2]
RUNNER = ROOT / "examples" / "cnn-first-five" / "run_saved.py"
spec = importlib.util.spec_from_file_location("run_saved", RUNNER)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class SyntheticToolify(http.server.ThreadingHTTPServer):
    def __init__(self, state):
        self.state = state
        self.requests = []
        super().__init__(("127.0.0.1", 0), Handler)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/v1/call":
            self.send_error(404)
            return
        if self.headers.get("Authorization") != "Bearer synthetic-token-value":
            self.send_error(401)
            return
        call = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append(call)
        if self.server.state.get("redirect"):
            self.send_response(302)
            self.send_header("Location", "/redirect-target")
            self.end_headers()
            return
        if call["operation"] == "workflow.run":
            result = {"id": "synthetic-job"}
        elif call["operation"] == "job.get":
            result = self.server.state["job"]
        else:
            self.send_error(400)
            return
        payload = json.dumps({"result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        length = len(payload) + 8 if self.server.state.get("truncated") else len(payload)
        self.send_header("Content-Length", str(length))
        self.end_headers()
        self.wfile.write(payload)
        if self.server.state.get("truncated"):
            self.close_connection = True

    def log_message(self, *_args):
        pass


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.state = {"job": {"state": "completed", "result": {"output": {"items": ["synthetic"]}}}}
        self.server = SyntheticToolify(self.state)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.temp = tempfile.TemporaryDirectory()
        self.token_file = pathlib.Path(self.temp.name) / "token.txt"
        self.token_file.write_text("synthetic-token-value\n", encoding="utf-8")

    def tearDown(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()
        self.temp.cleanup()

    def invoke(self, *extra):
        stdout, stderr = io.StringIO(), io.StringIO()
        argv = ["--url", self.url, "--token-file", str(self.token_file),
                "--account", "fixture-account", "--workflow", "fixture-workflow", *extra]
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = runner.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_runs_promoted_workflow_polls_job_and_prints_output(self):
        code, out, err = self.invoke()
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out), {"items": ["synthetic"]})
        self.assertEqual([c["operation"] for c in self.server.requests], ["workflow.run", "job.get"])
        run_args = self.server.requests[0]["arguments"]
        self.assertEqual(run_args, {"account_id": "fixture-account", "workflow_name": "fixture-workflow", "input": {}})
        self.assertEqual(self.server.requests[1]["arguments"], {"account_id": "fixture-account", "job_id": "synthetic-job"})
        self.assertNotIn("synthetic-token-value", out + err)

    def test_terminal_failure_does_not_expose_token(self):
        self.state["job"] = {"state": "failed", "result": {"output": None}}
        code, out, err = self.invoke()
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("failed", err)
        self.assertNotIn("synthetic-token-value", out + err)

    def test_timeout_after_polling_job(self):
        self.state["job"] = {"state": "running"}
        class FakeClock:
            now = 0.0

            def monotonic(self):
                return self.now

            def sleep(self, duration):
                self.now += duration

        with mock.patch.object(runner, "time", FakeClock()):
            code, out, err = self.invoke("--timeout", "0.4")
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("timed out", err.lower())
        self.assertEqual([c["operation"] for c in self.server.requests], ["workflow.run", "job.get"])
        self.assertNotIn("synthetic-token-value", out + err)

    def test_rejects_invalid_endpoint_and_timeout_before_request(self):
        for url in (
            "http://example.invalid:7317",
            "http://127.0.0.1",
            "https://127.0.0.1:7317",
            "http://127.0.0.1:7317/private-path",
            "http://127.0.0.1:7317/?redirect=elsewhere",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                runner._local_endpoint(url)
        for timeout in ("0", "nan", "inf", "-inf", "1e300", "3600.01"):
            with self.subTest(timeout=timeout):
                code, out, err = self.invoke(f"--timeout={timeout}")
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertIn("--timeout", err)
        self.assertEqual(self.server.requests, [])

    def test_redirect_is_not_followed_with_bearer_token(self):
        self.state["redirect"] = True
        code, out, err = self.invoke()
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("HTTP 302", err)
        self.assertEqual([call["operation"] for call in self.server.requests], ["workflow.run"])
        self.assertNotIn("synthetic-token-value", out + err)

    def test_truncated_response_is_reported_without_traceback_or_token(self):
        self.state["truncated"] = True
        code, out, err = self.invoke()
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("Toolify request failed", err)
        self.assertNotIn("Traceback", err)
        self.assertNotIn("synthetic-token-value", out + err)

    def test_rejects_empty_identifiers_and_empty_token_file(self):
        for account, workflow in (("", "fixture-workflow"), ("fixture-account", "  ")):
            stdout, stderr = io.StringIO(), io.StringIO()
            argv = ["--url", self.url, "--token-file", str(self.token_file),
                    "--account", account, "--workflow", workflow]
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = runner.main(argv)
            self.assertEqual(code, 1)
            self.assertEqual(stdout.getvalue(), "")
        self.token_file.write_text("  \n", encoding="utf-8")
        code, out, err = self.invoke()
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("--token-file", err)
        self.assertEqual(self.server.requests, [])


if __name__ == "__main__":
    unittest.main()
