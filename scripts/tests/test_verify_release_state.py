"""Check the boundary between generated catalog text and preserved state."""
import copy
from contextlib import contextmanager, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location(
    "verify_release_state", Path(__file__).resolve().parents[1] / "verify_release_state.py"
)
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class ReleaseStateComparison(unittest.TestCase):
    def setUp(self):
        self.baseline = {
            "account": {
                "account": {"grants": {"reader": ["workflow.get"]}, "environment_id": "env"},
                "allowed_operations": ["workflow.get"],
                "permission_catalog": {
                    "operations": [{"id": "workflow.get", "description": "Old text"}],
                    "default_operations": ["workflow.get"],
                    "http_operations": [{"id": "read", "description": "GET https://example.invalid"}],
                },
            },
            "workflow": {"spec": {"evidence": ["run/event"]}, "source_sha256": "original"},
            "artifact": {"text": "generated fixture"},
        }

    def test_tool_description_can_change_without_mutating_input(self):
        changed = copy.deepcopy(self.baseline)
        changed["account"]["permission_catalog"]["operations"][0]["description"] = "New text"
        self.assertEqual(release.comparable_snapshot(self.baseline), release.comparable_snapshot(changed))
        self.assertEqual(self.baseline["account"]["permission_catalog"]["operations"][0]["description"], "Old text")

    def test_durable_fields_and_other_catalog_fields_are_compared(self):
        changes = [
            ("grant", lambda value: value["account"]["account"]["grants"]["reader"].clear()),
            ("environment", lambda value: value["account"]["account"].update(environment_id="other")),
            ("operation", lambda value: value["account"]["permission_catalog"]["operations"][0].update(id="other")),
            ("http policy", lambda value: value["account"]["permission_catalog"]["http_operations"][0].update(description="other")),
            ("workflow", lambda value: value["workflow"].update(source_sha256="changed")),
            ("evidence", lambda value: value["artifact"].update(text="changed")),
        ]
        for label, change in changes:
            with self.subTest(label=label):
                changed = copy.deepcopy(self.baseline)
                change(changed)
                self.assertNotEqual(release.comparable_snapshot(self.baseline), release.comparable_snapshot(changed))

    def test_missing_or_non_string_description_is_rejected(self):
        for description in (None, 42):
            with self.subTest(description=description):
                changed = copy.deepcopy(self.baseline)
                changed["account"]["permission_catalog"]["operations"][0]["description"] = description
                with self.assertRaisesRegex(RuntimeError, "description is missing or invalid"):
                    release.comparable_snapshot(changed)

    def test_candidate_reverse_open_reports_loss_without_certifying_preservation(self):
        expected = {"link_outcome": {"count": 1}, "json_outcome": {"operation": "fixture.read"}}
        lost = release.policy_probe_result(expected, {"link_outcome": None, "json_outcome": expected["json_outcome"]})
        self.assertEqual(lost["status"], "incompatible")
        self.assertEqual(lost["changed_or_missing_policy_fields"], ["link_outcome"])
        self.assertFalse(lost["direct_reverse_open_supported"])
        changed = release.policy_probe_result(expected, {"link_outcome": {"count": 2}, "json_outcome": expected["json_outcome"]})
        self.assertEqual(changed["status"], "incompatible")
        preserved = release.policy_probe_result(expected, copy.deepcopy(expected))
        self.assertEqual(preserved["status"], "not_established")
        self.assertFalse(preserved["direct_reverse_open_supported"])

    def test_candidate_reverse_probe_refuses_invalid_fixture(self):
        valid = {"link_outcome": {"count": 1}, "json_outcome": {"operation": "fixture.read"}}
        for invalid in ({}, {"link_outcome": None, "json_outcome": valid["json_outcome"]}, {"link_outcome": {}, "json_outcome": valid["json_outcome"]}):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(RuntimeError, "fixture was not created"):
                release.policy_probe_result(invalid, valid)
        with self.assertRaisesRegex(RuntimeError, "fixture was not created"):
            release.policy_probe_result(valid, {})

    def test_candidate_fixture_must_match_requested_policies(self):
        expected = {"link_outcome": {"count": 1}, "json_outcome": {"operation": "fixture.read"}}
        release.check_candidate_policy_fixture(expected, copy.deepcopy(expected))
        actual = copy.deepcopy(expected)
        actual["link_outcome"]["count"] = 2
        with self.assertRaisesRegex(RuntimeError, "did not persist"):
            release.check_candidate_policy_fixture(expected, actual)

    def test_failed_baseline_probe_restores_backup_before_inconclusive_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            backup = root / "backup"
            backup.mkdir()
            (backup / "state.json").write_text(json.dumps({"environments": {}}))
            (backup / "owner.token").write_text("generated-test-token")
            called = []

            @contextmanager
            def fake_service(binary, state, go, log):
                called.append(log.name)
                if binary == "baseline":
                    # Simulate a baseline that modifies its disposable copy
                    # before exiting; this does not prove intentional refusal.
                    (state / "state.json").write_text("{}")
                    raise RuntimeError("baseline failed")

                def api(operation, arguments):
                    if operation == "environment.put":
                        saved = json.loads((state / "state.json").read_text())
                        saved["environments"][arguments["id"]] = arguments
                        (state / "state.json").write_text(json.dumps(saved))
                    return {}

                yield api

            with mock.patch.object(release, "service", fake_service), mock.patch.object(release, "snapshot", return_value={"fixture": "unchanged"}):
                result = release.probe_candidate_policies("baseline", "candidate", backup, {}, {"fixture": "unchanged"}, release.digest(backup / "owner.token"), "go", root)
            self.assertEqual(result["status"], "inconclusive")
            self.assertFalse(result["direct_reverse_open_supported"])
            self.assertEqual(result["untouched_candidate_backup_restore"], "verified for generated fixture")
            self.assertIn("candidate-restore.log", called)
            self.assertEqual(release.candidate_policies(root / "candidate-restored"), release.candidate_policies(root / "candidate-backup"))

    def test_unreadable_reverse_state_restores_backup_before_inconclusive_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            backup = root / "backup"
            backup.mkdir()
            (backup / "state.json").write_text(json.dumps({"environments": {}}))
            (backup / "owner.token").write_text("generated-test-token")
            called = []

            @contextmanager
            def fake_service(binary, state, go, log):
                called.append(log.name)
                if binary == "baseline":
                    # The baseline reaches readiness but leaves a corrupt copy.
                    (state / "state.json").write_text("{invalid JSON")
                    yield lambda *_: {}
                    return

                def api(operation, arguments):
                    if operation == "environment.put":
                        saved = json.loads((state / "state.json").read_text())
                        saved["environments"][arguments["id"]] = arguments
                        (state / "state.json").write_text(json.dumps(saved))
                    return {}

                yield api

            with mock.patch.object(release, "service", fake_service), mock.patch.object(release, "snapshot", return_value={"fixture": "unchanged"}):
                result = release.probe_candidate_policies("baseline", "candidate", backup, {}, {"fixture": "unchanged"}, release.digest(backup / "owner.token"), "go", root)
            self.assertEqual(result["status"], "inconclusive")
            self.assertEqual(result["error_type"], "JSONDecodeError")
            self.assertFalse(result["direct_reverse_open_supported"])
            self.assertEqual(result["untouched_candidate_backup_restore"], "verified for generated fixture")
            self.assertIn("candidate-restore.log", called)
            self.assertEqual(release.candidate_policies(root / "candidate-restored"), release.candidate_policies(root / "candidate-backup"))

    def test_inconclusive_report_exits_nonzero_after_printing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = [root / name for name in ("before", "candidate", "seed", "go")]
            for path in paths:
                path.write_text("generated fixture")
            args = ["verify_release_state.py"]
            for name, path in zip(("before", "candidate", "seed", "go"), paths):
                args.extend(("--" + name, str(path)))
            output = io.StringIO()
            with mock.patch.object(sys, "argv", args), mock.patch.object(release, "verify", return_value={"status": "inconclusive"}), redirect_stdout(output):
                with self.assertRaises(SystemExit) as exit_error:
                    release.main()
            self.assertEqual(exit_error.exception.code, 1)
            self.assertEqual(json.loads(output.getvalue())["status"], "inconclusive")

    def test_baseline_scope_labels_are_machine_readable(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = [root / name for name in ("before", "candidate", "seed", "go")]
            for path in paths:
                path.write_text("generated fixture")
            for kind, wording in (("self", "does not test a prior version"), ("ancestor", "does not certify earlier private deployments")):
                with self.subTest(kind=kind):
                    args = ["verify_release_state.py", "--baseline-kind", kind]
                    for name, path in zip(("before", "candidate", "seed", "go"), paths):
                        args.extend(("--" + name, str(path)))
                    output = io.StringIO()
                    with mock.patch.object(sys, "argv", args), mock.patch.object(release, "verify", return_value={"status": "limited"}), redirect_stdout(output):
                        release.main()
                    result = json.loads(output.getvalue())
                    self.assertEqual(result["baseline_kind"], kind)
                    self.assertIn(wording, result["baseline_scope"])

    def test_candidate_policy_reader_reports_missing_environment_and_field(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            state = {"environments": {"release-new-link": {"link_outcome": {"count": 1}}, "release-new-json": {}}}
            (root / "state.json").write_text(json.dumps(state))
            self.assertEqual(release.candidate_policies(root), {"link_outcome": {"count": 1}, "json_outcome": None})
            del state["environments"]["release-new-link"]
            (root / "state.json").write_text(json.dumps(state))
            self.assertEqual(release.candidate_policies(root), {"link_outcome": None, "json_outcome": None})
            state["environments"]["release-new-link"] = "invalid"
            (root / "state.json").write_text(json.dumps(state))
            with self.assertRaisesRegex(RuntimeError, "invalid environment"):
                release.candidate_policies(root)

    def test_backup_fingerprint_detects_content_and_file_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "nested").mkdir()
            file = root / "nested" / "fixture"
            file.write_bytes(b"generated")
            original = release.tree_digest(root)
            file.write_bytes(b"changed")
            self.assertNotEqual(release.tree_digest(root), original)
            file.write_bytes(b"generated")
            (root / "extra").write_bytes(b"fixture")
            self.assertNotEqual(release.tree_digest(root), original)


if __name__ == "__main__":
    unittest.main()
