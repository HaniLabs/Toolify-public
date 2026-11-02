import unittest
from integrations.android.log_stream import parse_line, start_ticks

class LogStreamParsing(unittest.TestCase):
    def test_scope_and_source_clock(self):
        raw=b'1792650000.123456  324  567 I Settings: private example\n'
        row=parse_line(raw,324,1792650000)
        self.assertEqual((row['pid'],row['tid'],row['priority']),(324,567,'I'))
        self.assertEqual(row['epoch'],1792650000.123456)
        self.assertIsNone(parse_line(raw,325,1792650000))
        self.assertIsNone(parse_line(raw,324,1792650001))
        self.assertIsNone(parse_line(b'--------- beginning of main',324,0))
    def test_linux_start_identity_with_parentheses(self):
        self.assertEqual(start_ticks('324 (strange name) here) S '+' '.join(str(i) for i in range(4,30))), '22')
        with self.assertRaises((ValueError,IndexError)):start_ticks('invalid')

from integrations.android.log_stream import selected_names, unique_package_uid, process_matches, Observer

class HelperScope(unittest.TestCase):
    def test_selection_and_shared_uid_refusal(self):
        self.assertEqual(selected_names('org.example.app',['worker']), ['org.example.app','org.example.app:worker'])
        for helpers in [['worker;id'], ['worker','worker'], [':worker'], ['x']*8, 'worker']:
            with self.assertRaises(ValueError): selected_names('org.example.app',helpers)
        raw='package:android uid:1000\npackage:org.example.app uid:10123\npackage:org.example.other uid:10124'
        self.assertEqual(unique_package_uid(raw,'org.example.app'),10123)
        for bad in [raw.replace('10124','10123'),raw.replace('10123','1000'),raw+'\ntruncated',raw+'\npackage:org.example.app uid:10123']:
            with self.assertRaises(ValueError):unique_package_uid(bad,'org.example.app')
    def test_exact_cmdline_and_all_uid_fields(self):
        status='Name:\tworker\nUid:\t10123\t10123\t10123\t10123\n'
        self.assertTrue(process_matches('org.example.app:worker\0',status,'org.example.app:worker',10123))
        for cmd in ['org.example.app:worker2\0','org.example.app:worker\0extra\0']:
            self.assertFalse(process_matches(cmd,status,'org.example.app:worker',10123))
        self.assertFalse(process_matches('org.example.app:worker',status.replace('10123','10124',1),'org.example.app:worker',10123))

class SampledIdentity(unittest.IsolatedAsyncioTestCase):
    async def test_pid_reuse_between_samples_is_not_admitted(self):
        calls=[]
        stat=lambda ticks:'42 (worker) S '+' '.join(['0']*18+[str(ticks)])
        async def shell(cmd,allow_empty=False):
            calls.append(cmd)
            if cmd.startswith('pidof'):return '42'
            if cmd.endswith('/cmdline'):return 'org.example.app:worker\0'
            if cmd.endswith('/status'):return 'Uid:\t10123\t10123\t10123\t10123'
            return stat(100 if calls.count(cmd)==1 else 200)
        observer=Observer(shell,{'boot_id':'boot'},'org.example.app',['org.example.app','org.example.app:worker']);observer.uid=10123
        self.assertIsNone(await observer.identity('org.example.app:worker'))
    async def test_boot_and_uid_changes_fail(self):
        values=['boot','package:org.example.app uid:10123','boot','package:org.example.app uid:10124']
        async def shell(cmd,allow_empty=False):return values.pop(0)
        observer=Observer(shell,{'boot_id':'boot'},'org.example.app',['org.example.app','org.example.app:worker'])
        await observer.check()
        with self.assertRaises(RuntimeError):await observer.check()
        values.append('different-boot')
        with self.assertRaises(RuntimeError):await observer.check()

from integrations.android.log_stream import launch_tracked
import asyncio

class SpawnOwnership(unittest.IsolatedAsyncioTestCase):
    async def test_cancellation_during_creation_still_registers_child(self):
        gate=asyncio.Event();started=asyncio.Event();owned=[];child=object()
        async def launch():
            started.set();await gate.wait();return child
        task=asyncio.create_task(launch_tracked(launch(),owned.append))
        await started.wait();task.cancel();await asyncio.sleep(0);gate.set()
        with self.assertRaises(asyncio.CancelledError):await task
        self.assertEqual(owned,[child])
