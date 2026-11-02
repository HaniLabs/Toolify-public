import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'verify_linux_host.py'
SPEC = importlib.util.spec_from_file_location('verify_linux_host', SCRIPT)
verify_linux_host = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify_linux_host)


class LinuxHostWrapperConfigTests(unittest.TestCase):
    def test_cli_requires_separate_host_and_guest_context(self):
        args = verify_linux_host.build_parser().parse_args([
            '--space', 'fixture:arm64', '--daemon', '/tmp/fixture.sock',
            '--host-cli', '/host/bin/cua', '--host-cua-home', '/host/private home',
            '--guest-cli', '/guest/bin/cua', '--guest-cua-home', '/guest/private home',
            '--guest-go', '/guest/tool chain/bin/go'])
        self.assertEqual(str(args.host_cli), '/host/bin/cua')
        self.assertEqual(args.host_cua_home, '/host/private home')
        self.assertEqual(args.guest_cli, '/guest/bin/cua')
        self.assertEqual(args.guest_cua_home, '/guest/private home')
        self.assertEqual(args.guest_go, '/guest/tool chain/bin/go')
        for omitted in ('--host-cli', '--host-cua-home', '--guest-cli', '--guest-cua-home', '--guest-go'):
            argv = ['--space', 'fixture:arm64', '--daemon', '/tmp/fixture.sock',
                    '--host-cli', '/host/cua', '--host-cua-home', '/host/home',
                    '--guest-cli', '/guest/cua', '--guest-cua-home', '/guest/home',
                    '--guest-go', '/guest/go']
            index = argv.index(omitted)
            del argv[index:index+2]
            with self.assertRaises(SystemExit):
                verify_linux_host.build_parser().parse_args(argv)

        local, host_env = verify_linux_host.build_local_cua_command(
            args.host_cli, args.host_cua_home, args.daemon, args.space, 'cp',
            '/tmp/archive; safe', 'fixture:arm64:/tmp/destination')
        self.assertEqual(local[0], '/host/bin/cua')
        self.assertEqual(local[1:3], ['sb', 'cp'])
        self.assertEqual(host_env['CUA_HOME'], '/host/private home')
        self.assertNotIn('/guest/', ' '.join(local))
        self.assertNotIn('WORKFLOW_LINUX_CUA', host_env)

    def test_generated_guest_config_is_safely_quoted_and_distinct(self):
        command = verify_linux_host.build_guest_command(
            space='fixture:arm64; echo unsafe', guest='/tmp/guest work',
            guest_cli='/guest/bin/cua; echo unsafe', guest_cua_home='/guest/private home',
            guest_go='/guest/tool chain/bin/go')
        self.assertIn("WORKFLOW_LINUX_CUA='/guest/bin/cua; echo unsafe'", command)
        self.assertIn("WORKFLOW_LINUX_CUA_HOME='/guest/private home'", command)
        self.assertIn("WORKFLOW_LINUX_GO='/guest/tool chain/bin/go'", command)
        self.assertIn("WORKFLOW_TEST_SPACE='fixture:arm64; echo unsafe'", command)
        self.assertIn("'/guest/bin/cua; echo unsafe' sb exec", command)
        self.assertIn("--state-dir '/guest/private home/sandboxes'", command)
        self.assertNotIn('/host/', command)
        self.assertIn("mkdir -m 700 '/tmp/guest work'", command)


if __name__ == '__main__':
    unittest.main()
