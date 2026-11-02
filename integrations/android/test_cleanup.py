import os
from pathlib import Path
import unittest
from unittest.mock import patch
from integrations.android.cleanup import check_processes, verify
from integrations.android.local import WORK


class CleanupProof(unittest.TestCase):
    def test_blocks_runtime_and_environment_processes_without_signals(self):
        state = Path('/private/test/android/device')
        check_processes('1 /sbin/launchd\n2 /usr/bin/other\n', state, 999)
        for command in [str(WORK/'sdk/emulator/qemu/bin'), str(WORK/'runtime-sdk/platform-tools/adb'),
                        'python bridge.py '+str(state)+' com.android.settings',
                        'python -u '+str(WORK.parent.parent/'integrations/android/log_stream.py')]:
            with self.assertRaisesRegex(RuntimeError, 'still present'):
                check_processes('123 '+command+'\n', state, 999)
        check_processes('999 python '+str(state)+'\n', state, 999)
        with self.assertRaises(RuntimeError): check_processes('unreadable', state, 999)

    @patch('integrations.android.cleanup.platform.machine', return_value='arm64')
    @patch('integrations.android.cleanup.platform.system', return_value='Darwin')
    def test_ports_and_inspection_errors_refuse_proof(self, *_):
        import subprocess
        ps = subprocess.CompletedProcess([], 0, '1 /sbin/launchd\n', '')
        for ports in [subprocess.CompletedProcess([], 0, 'p123\n', ''),
                      subprocess.CompletedProcess([], 1, '', 'inspection failed'),
                      subprocess.CompletedProcess([], 2, '', '')]:
            with patch('integrations.android.cleanup.subprocess.run', side_effect=[ps, ports]):
                with self.assertRaises(RuntimeError): verify('/private/test/android/device')
        with patch('integrations.android.cleanup.subprocess.run', side_effect=[ps, subprocess.CompletedProcess([], 1, '', '')]):
            self.assertTrue(verify('/private/test/android/device')['private_ports_clear'])
