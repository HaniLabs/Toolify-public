"""Private Keyvault runners reject unsafe endpoints before side effects."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


SCRIPTS = Path(__file__).resolve().parents[1]


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sys.path.insert(0, str(SCRIPTS))
import private_permissions
login = load_script("keyvault_live_login")
verify = load_script("verify_keyvault_authenticated_go")


BAD_ORIGINS = (
    "http://localhost:7317", "http://127.0.0.2:7317", "http://0.0.0.0:7317",
    "https://127.0.0.1:7317", "http://127.0.0.1", "http://127.0.0.1:0",
    "http://127.0.0.1:65536", "http://127.0.0.1:07317",
    "http://127.0.0.1:7317/path", "http://127.0.0.1:7317?x=1",
    "http://user@127.0.0.1:7317", "http://127.0.0.1:7317@192.0.2.1",
)


class KeyvaultPrivateConfigTests(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ, {}, clear=False)
        env.start()
        self.addCleanup(env.stop)
        old_umask = os.umask(0o077)
        os.umask(old_umask)
        self.addCleanup(os.umask, old_umask)
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.token = self.root / "owner.token"
        self.token.write_text("synthetic-owner-token\n")
        self.token.chmod(0o600)
        self.receipt = self.state / "login-run.json"
        self.binary = self.root / "product"
        self.binary.write_text("synthetic executable placeholder")
        self.binary.chmod(0o700)
        self.preserve = self.root / "preserve.txt"
        self.preserve.write_text("keep unchanged\n")

    def tearDown(self):
        self.temp.cleanup()

    def login_args(self, fixture="http://127.0.0.1:8123", service="http://127.0.0.1:7317", stage="status"):
        return [stage, "--service-url", service, "--fixture-origin", fixture,
                "--state-dir", str(self.state), "--owner-token-file", str(self.token)]

    def verify_args(self, service="http://127.0.0.1:7317"):
        return ["--service-url", service, "--state-dir", str(self.state),
                "--owner-token-file", str(self.token), "--preserve-file", str(self.preserve),
                "--product-binary", str(self.binary)]

    def test_login_rejects_nonliteral_or_invalid_service_and_fixture_urls_before_call(self):
        for bad in BAD_ORIGINS:
            for option in ("service", "fixture"):
                with self.subTest(url=bad, option=option):
                    args = self.login_args(service=bad) if option == "service" else self.login_args(fixture=bad)
                    with mock.patch.object(sys, "argv", ["keyvault_live_login.py", *args]), \
                         mock.patch.object(login, "call", side_effect=AssertionError("service request")) as call:
                        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                            login.main()
                        call.assert_not_called()

    def test_prepare_identifiers_are_unique_and_clearly_synthetic(self):
        first = login.fresh_fixture_ids()
        second = login.fresh_fixture_ids()
        self.assertEqual(set(first), {"account_id", "environment_id", "profile"})
        self.assertEqual(set(second), set(first))
        self.assertEqual(len(set(first.values())), len(first))
        self.assertEqual(len(set(second.values())), len(second))
        self.assertTrue(all(value.startswith("synthetic-fixture-") for value in first.values()))
        self.assertTrue(all(value.startswith("synthetic-fixture-") for value in second.values()))
        self.assertEqual(len(set(first.values()) & set(second.values())), 0)

    def test_login_rejects_bad_retained_origin_and_origin_mismatch_before_call(self):
        cases = [("not-a-url", "invalid"), ("http://localhost:8123", "invalid"),
                 ("http://127.0.0.1:8124", "mismatch")]
        for origin, label in cases:
            with self.subTest(origin=origin, label=label):
                self.receipt.write_text(json.dumps({"account_id": "synthetic-account", "run_id": "synthetic-run",
                                                    "origin": origin, "service_url": "http://127.0.0.1:7317"}))
                with mock.patch.object(sys, "argv", ["keyvault_live_login.py", *self.login_args()]), \
                     mock.patch.object(login, "call", side_effect=AssertionError("service request")) as call:
                    with self.assertRaises(SystemExit):
                        login.main()
                    call.assert_not_called()

    def test_go_verifier_rejects_nonliteral_or_invalid_service_url_before_call(self):
        for bad in BAD_ORIGINS:
            with self.subTest(url=bad), \
                 mock.patch.object(sys, "argv", ["verify_keyvault_authenticated_go.py", *self.verify_args(bad)]), \
                 mock.patch.object(verify, "call", side_effect=AssertionError("service request")) as call:
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    verify.main()
                call.assert_not_called()

    def test_go_verifier_rejects_invalid_retained_origin_before_service_or_fixture_request(self):
        for origin in ("http://localhost:8123", "http://127.0.0.1:65536", "https://127.0.0.1:8123/path"):
            with self.subTest(origin=origin):
                self.receipt.write_text(json.dumps({"account_id": "synthetic-account", "run_id": "synthetic-run",
                                                    "origin": origin, "service_url": "http://127.0.0.1:7317"}))
                with mock.patch.object(sys, "argv", ["verify_keyvault_authenticated_go.py", *self.verify_args()]), \
                     mock.patch.object(verify, "call", side_effect=AssertionError("service request")) as call, \
                     mock.patch.object(verify.urllib.request, "urlopen", side_effect=AssertionError("fixture request")) as urlopen:
                    with self.assertRaises(SystemExit):
                        verify.main()
                    call.assert_not_called()
                    urlopen.assert_not_called()

    def test_login_rejects_missing_or_mismatched_retained_service_url_before_call(self):
        base = {"account_id": "synthetic-account", "run_id": "synthetic-run",
                "origin": "http://127.0.0.1:8123"}
        cases = [(base, "missing"), ({**base, "service_url": "http://127.0.0.1:7318"}, "mismatch")]
        for receipt, label in cases:
            with self.subTest(service_url=receipt.get("service_url"), label=label):
                self.receipt.write_text(json.dumps(receipt))
                with mock.patch.object(sys, "argv", ["keyvault_live_login.py", *self.login_args()]), \
                     mock.patch.object(login, "call", side_effect=AssertionError("service request")) as call:
                    with self.assertRaisesRegex(SystemExit, "service URL"):
                        login.main()
                    call.assert_not_called()

    def test_go_verifier_rejects_missing_or_mismatched_retained_service_url_before_call(self):
        base = {"account_id": "synthetic-account", "run_id": "synthetic-run",
                "origin": "http://127.0.0.1:8123"}
        cases = [(base, "missing"), ({**base, "service_url": "http://127.0.0.1:7318"}, "mismatch")]
        for receipt, label in cases:
            with self.subTest(service_url=receipt.get("service_url"), label=label):
                self.receipt.write_text(json.dumps(receipt))
                with mock.patch.object(sys, "argv", ["verify_keyvault_authenticated_go.py", *self.verify_args()]), \
                     mock.patch.object(verify, "call", side_effect=AssertionError("service request")) as call:
                    with self.assertRaisesRegex(SystemExit, "service URL"):
                        verify.main()
                    call.assert_not_called()

    def _assert_private_config_rejected_before_token_read_or_network(self, script, args, state_mode=None,
                                                                      token_mode=None, token_symlink=False):
        if state_mode is not None:
            self.state.chmod(state_mode)
        if token_mode is not None:
            self.token.chmod(token_mode)
        token_arg = self.token
        if token_symlink:
            link = self.root / "owner-token-link"
            link.unlink(missing_ok=True)
            link.symlink_to(self.token)
            token_arg = link
            args = [str(link) if item == str(self.token) else item for item in args]

        with mock.patch.object(sys, "argv", [script.__name__ + ".py", *args]), \
             mock.patch.object(script, "read_private_token", side_effect=AssertionError("token read")) as read_token, \
             mock.patch.object(script, "call", side_effect=AssertionError("service request")) as call, \
             mock.patch.object(script.urllib.request, "urlopen", side_effect=AssertionError("fixture request")) as urlopen, \
             contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            script.main()
        read_token.assert_not_called()
        call.assert_not_called()
        urlopen.assert_not_called()

    def test_login_rejects_group_or_other_accessible_state_and_token_before_side_effects(self):
        self._assert_private_config_rejected_before_token_read_or_network(
            login, self.login_args(), state_mode=0o755)
        self.state.chmod(0o700)
        self._assert_private_config_rejected_before_token_read_or_network(
            login, self.login_args(), token_mode=0o644)

    def test_go_verifier_rejects_group_or_other_accessible_state_and_token_before_side_effects(self):
        self._assert_private_config_rejected_before_token_read_or_network(
            verify, self.verify_args(), state_mode=0o755)
        self.state.chmod(0o700)
        self._assert_private_config_rejected_before_token_read_or_network(
            verify, self.verify_args(), token_mode=0o644)

    def test_both_runners_reject_owner_token_symlink_before_read_or_side_effects(self):
        self._assert_private_config_rejected_before_token_read_or_network(
            login, self.login_args(), token_symlink=True)
        self._assert_private_config_rejected_before_token_read_or_network(
            verify, self.verify_args(), token_symlink=True)

    def test_private_state_and_token_modes_are_accepted(self):
        # Exercise the real entry points with synthetic state and mocked local
        # service responses; no Cua process or external service is contacted.
        self.state.chmod(0o700)
        self.token.chmod(0o600)
        self.receipt.write_text(json.dumps({"account_id": "synthetic-account", "run_id": "synthetic-run",
                                            "origin": "http://127.0.0.1:8123",
                                            "service_url": "http://127.0.0.1:7317"}))
        with mock.patch.object(sys, "argv", ["keyvault_live_login.py", *self.login_args()]), \
             mock.patch.object(login, "call", return_value={"phase": "none", "submitted": False}) as call:
            with contextlib.redirect_stdout(io.StringIO()):
                login.main()
            call.assert_called_once()

    def test_runners_refuse_token_read_when_no_follow_is_unavailable(self):
        with mock.patch.object(private_permissions, "hasattr", lambda obj, name: False if name == "O_NOFOLLOW" else hasattr(obj, name), create=True), \
             mock.patch.object(private_permissions.os, "open", side_effect=AssertionError("unsafe open")) as open_token:
            with self.assertRaisesRegex(ValueError, "O_NOFOLLOW"):
                private_permissions.read_private_token(self.token)
            open_token.assert_not_called()

if __name__ == "__main__":
    unittest.main()
