import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import linux_verification
import verify_linux_space


class LinuxVerificationConfigTests(unittest.TestCase):
    def test_linux_space_event_inputs_are_explicit(self):
        with self.assertRaisesRegex(RuntimeError, 'WORKFLOW_TEST_CUA_DAEMON'):
            verify_linux_space.event_inputs({})
        with self.assertRaisesRegex(RuntimeError, 'WORKFLOW_TEST_CUA_FIXTURE_LOG'):
            verify_linux_space.event_inputs({'WORKFLOW_TEST_CUA_DAEMON': '/tmp/fixture-cua.sock'})

    def test_linux_space_event_inputs_propagate_caller_paths(self):
        configured = {
            'WORKFLOW_TEST_CUA_DAEMON': '/tmp/fixture daemon.sock',
            'WORKFLOW_TEST_CUA_FIXTURE_LOG': '/guest/fixtures/form events.jsonl',
        }
        self.assertEqual(verify_linux_space.event_inputs(configured), (
            configured['WORKFLOW_TEST_CUA_DAEMON'],
            configured['WORKFLOW_TEST_CUA_FIXTURE_LOG'],
        ))
        self.assertEqual(verify_linux_space.event_command(
            '/fixture/bin/cua', 'local:fixture-space', *verify_linux_space.event_inputs(configured)),
            ['/fixture/bin/cua', 'sb', 'exec', 'local:fixture-space', '--daemon',
             '/tmp/fixture daemon.sock', '--', 'cat', '/guest/fixtures/form events.jsonl'])

    def test_space_is_required_on_all_hosts(self):
        for platform in ('linux', 'darwin'):
            with self.subTest(platform=platform):
                with patch.object(linux_verification.sys, 'platform', platform), patch.dict(
                        os.environ, {}, clear=True):
                    with self.assertRaisesRegex(RuntimeError, 'WORKFLOW_TEST_SPACE'):
                        linux_verification.space_name()

    def test_explicit_host_values_are_used(self):
        env = {
            'WORKFLOW_LINUX_HOST_TEST': '1',
            'WORKFLOW_TEST_SPACE': 'local:fixture-space',
            'WORKFLOW_LINUX_GO': '/opt/test/go',
            'WORKFLOW_LINUX_CUA': '/opt/test/cua',
            'WORKFLOW_LINUX_CUA_HOME': '/var/tmp/cua-home',
        }
        with patch.object(linux_verification.sys, 'platform', 'linux'), patch.dict(os.environ, env, clear=True):
            self.assertEqual(linux_verification.space_name(), 'local:fixture-space')
            args = linux_verification.service_args('/tmp/workflow', '/tmp/state', 1234)
        self.assertIn('/opt/test/go', args)
        self.assertIn('/opt/test/cua', args)
        self.assertIn('/var/tmp/cua-home', args)
        self.assertIn('/var/tmp/cua-home/sandboxes', args)

    def test_explicit_space_is_used_on_non_linux_host(self):
        env = {'WORKFLOW_TEST_SPACE': 'local:test-space'}
        with patch.object(linux_verification.sys, 'platform', 'darwin'), patch.dict(os.environ, env, clear=True):
            self.assertEqual(linux_verification.space_name(), 'local:test-space')

    def test_space_name_matches_product_target_name_rules(self):
        for valid in ('local:A', 'local:test_space-7', 'direct:127.0.0.1:1', 'direct:127.0.0.1:65535'):
            with self.subTest(valid=valid), patch.dict(os.environ, {'WORKFLOW_TEST_SPACE': valid}, clear=True):
                self.assertEqual(linux_verification.space_name(), valid)
        invalid = (
            'local:.', 'local:..', 'local:é', 'local:' + ('a' * 65),
            'direct:127.0.0.1:01', 'direct:127.0.0.1:65536', 'direct:127.0.0.2:1234',
        )
        for value in invalid:
            with self.subTest(invalid=value), patch.dict(os.environ, {'WORKFLOW_TEST_SPACE': value}, clear=True):
                with self.assertRaisesRegex(RuntimeError, 'WORKFLOW_TEST_SPACE'):
                    linux_verification.space_name()

    def test_space_paths_follow_configured_space_without_live_cua(self):
        home = Path('/tmp/test-cua-home')
        first = linux_verification.space_paths('local:first-test-space', home)
        second = linux_verification.space_paths('local:second-test-space', home)
        self.assertNotEqual(first, second)
        self.assertEqual(first[1], home / 'sandboxes' / 'first-test-space.json')
        self.assertEqual(second[1], home / 'sandboxes' / 'second-test-space.json')

    def test_space_paths_refuse_nonlocal_or_path_like_ids(self):
        for candidate in ('direct:127.0.0.1:7345', 'local:../outside', 'local:.', 'local:..',
                          'local:é', 'local:' + ('a' * 65)):
            with self.subTest(candidate=candidate):
                with self.assertRaisesRegex(RuntimeError, 'WORKFLOW_TEST_SPACE'):
                    linux_verification.space_paths(candidate, Path('/tmp/test-cua-home'))

    def test_missing_host_paths_are_refused(self):
        with patch.object(linux_verification.sys, 'platform', 'linux'), patch.dict(
                os.environ, {'WORKFLOW_LINUX_HOST_TEST': '1'}, clear=True):
            with self.assertRaisesRegex(RuntimeError, 'WORKFLOW_LINUX_GO'):
                linux_verification.service_args('/tmp/workflow', '/tmp/state', 1234)


if __name__ == '__main__':
    unittest.main()
