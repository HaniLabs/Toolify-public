"""The fixture client must confine its bearer token to the local service."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import io
import json
from pathlib import Path
import threading
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location(
    "fixture_client", Path(__file__).resolve().parents[1] / "client.py"
)
client = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(client)


@contextmanager
def server(status=200, location=None):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def handle_request(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            requests.append((self.command, self.path, self.headers.get("Authorization"), body))
            result = b'{"result":{"ok":true}}' if status == 200 else b'fixture error'
            self.send_response(status)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Length", str(len(result)))
            self.end_headers()
            self.wfile.write(result)

        do_GET = handle_request
        do_POST = handle_request

        def log_message(self, *args):
            pass

    instance = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=instance.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{instance.server_port}", requests
    finally:
        instance.shutdown()
        instance.server_close()
        thread.join()


class FixtureClientTests(unittest.TestCase):
    def test_invalid_target_is_rejected_before_token_read(self):
        targets = [
            "https://127.0.0.1:7317", "http://localhost:7317",
            "http://192.0.2.1:7317", "http://127.0.0.1",
            "http://127.0.0.1:0", "http://127.0.0.1:65536",
            "http://127.0.0.1:07317", "http://127.0.0.1:7317/path",
            "http://127.0.0.1:7317?query=1", "http://127.0.0.1:7317#fragment",
            "http://user@127.0.0.1:7317", "http://127.0.0.1:7317@192.0.2.1",
        ]
        for url in targets:
            with self.subTest(url=url), mock.patch.dict(client.os.environ, {"WORKFLOW_URL": url}, clear=True):
                with mock.patch.object(Path, "read_text", side_effect=AssertionError("token read")):
                    with self.assertRaisesRegex(ValueError, "WORKFLOW_URL"):
                        client.call("capabilities")

    def test_local_request_succeeds_without_using_configured_proxy(self):
        with server() as (proxy_url, proxy_requests), server() as (url, requests):
            environment = {
                "WORKFLOW_URL": url + "/", "WORKFLOW_TOKEN": "synthetic-token",
                "HTTP_PROXY": proxy_url, "http_proxy": proxy_url, "NO_PROXY": "", "no_proxy": "",
            }
            with mock.patch.dict(client.os.environ, environment, clear=True):
                self.assertEqual(client.call("capabilities", example=1), {"ok": True})
            self.assertEqual(proxy_requests, [])
            self.assertEqual(len(requests), 1)
            method, path, authorization, body = requests[0]
            self.assertEqual((method, path, authorization), ("POST", "/v1/call", "Bearer synthetic-token"))
            self.assertEqual(json.loads(body), {"operation": "capabilities", "arguments": {"example": 1}})

    def test_redirects_do_not_forward_token_and_http_error_body_is_preserved(self):
        with server() as (destination, forwarded):
            for status in (301, 302, 303, 307, 308):
                with self.subTest(status=status), server(status, destination) as (url, requests):
                    with mock.patch.dict(client.os.environ, {"WORKFLOW_URL": url, "WORKFLOW_TOKEN": "synthetic-token"}, clear=True):
                        with self.assertRaisesRegex(RuntimeError, "fixture error"):
                            client.call("capabilities")
                    self.assertEqual(len(requests), 1)
                    self.assertEqual(forwarded, [])

    def test_operation_specific_timeouts_are_preserved(self):
        for operation, timeout in (("capture.start", 395), ("task.start", 395), ("workflow.validate", 905), ("capabilities", 125)):
            with self.subTest(operation=operation), mock.patch.dict(client.os.environ, {"WORKFLOW_TOKEN": "synthetic-token"}, clear=True):
                opener = mock.Mock()
                opener.open.return_value.__enter__ = mock.Mock(return_value=io.BytesIO(b'{"result":{}}'))
                opener.open.return_value.__exit__ = mock.Mock(return_value=False)
                with mock.patch.object(client.urllib.request, "build_opener", return_value=opener):
                    client.call(operation)
                self.assertEqual(opener.open.call_args.kwargs["timeout"], timeout)


if __name__ == "__main__":
    unittest.main()
