import unittest
from integrations.android.readiness import parse_readiness

READY_DUMP = '''    KeyguardServiceDelegate
      showing=false
      inputRestricted=false
      screenState=SCREEN_STATE_ON
      interactiveState=INTERACTIVE_STATE_AWAKE
'''
LOCKED_DUMP = READY_DUMP.replace('showing=false','showing=true').replace('inputRestricted=false','inputRestricted=true')

class ReadinessParsing(unittest.TestCase):
    def test_awake_unlocked_and_independent_blockers(self):
        self.assertTrue(parse_readiness(READY_DUMP)['ready'])
        for old,new in [('showing=false','showing=true'),('inputRestricted=false','inputRestricted=true'),('SCREEN_STATE_ON','SCREEN_STATE_OFF'),('INTERACTIVE_STATE_AWAKE','INTERACTIVE_STATE_SLEEP')]:
            value=parse_readiness(READY_DUMP.replace(old,new))
            self.assertEqual(value['status'],'observed');self.assertFalse(value['ready'])
    def test_missing_duplicate_nested_and_unknown_fields_fail_closed(self):
        for raw in ['',READY_DUMP*2,READY_DUMP.replace('showing=false','showing=unknown'),READY_DUMP.replace('      showing=false','        showing=false'),READY_DUMP.replace('showing=false','showing=false\n      showing=true'),READY_DUMP.replace('      showing=false\n',''),READY_DUMP.replace('      showing=false','Other section\n      showing=false'),'x'*(2**21+1)]:
            self.assertFalse(parse_readiness(raw)['ready']);self.assertEqual(parse_readiness(raw)['status'],'unavailable')
        private=READY_DUMP+'      privateAccount=not-for-metadata\n'
        self.assertNotIn('not-for-metadata',str(parse_readiness(private)))

class ReadinessDispatch(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from integrations.android.test_input import Transport
        from integrations.android.bridge import Device,CheckedMobileTransport
        from cua_sandbox.interfaces.mobile import Mobile
        self.transport=Transport();self.device=Device(self.transport,Mobile(CheckedMobileTransport(self.transport)),'org.workflow.fixture','test','boot')
    async def test_locked_app_tree_has_no_actionable_refs(self):
        self.transport.readiness=LOCKED_DUMP
        result=await self.device.call('android_snapshot',{})
        self.assertFalse(result['interaction_available']);self.assertFalse(result['snapshot_id']);self.assertEqual(result['nodes'],0)
        self.assertTrue(result['readiness']['after']['keyguard_showing'])
        with self.assertRaises(ValueError):await self.device.call('android_launch',{})
        self.assertFalse(any(c.startswith(('input ','am start')) for c in self.transport.commands))
    async def test_lock_between_snapshot_and_dispatch_invalidates_refs(self):
        for tool,extra in [('android_tap',{'ref':'n0'}),('android_back',{}),('android_type',{'ref':'n0','text':'private'}),('android_key',{'ref':'n0','key':'enter'}),('android_scroll',{'ref':'n1','direction':'down'})]:
            self.transport.readiness=READY_DUMP;snap=await self.device.call('android_snapshot',{})
            self.transport.readiness=LOCKED_DUMP
            with self.assertRaises(ValueError):await self.device.call(tool,dict(snapshot_id=snap['snapshot_id'],**extra))
            self.assertFalse(self.device.snapshot_id)
        self.assertFalse(any(c.startswith('input ') for c in self.transport.commands))
    async def test_screen_change_during_snapshot_prevents_refs(self):
        async def screenshot():self.transport.readiness=LOCKED_DUMP;return b'PNG fixture'
        self.transport.screenshot=screenshot
        result=await self.device.call('android_snapshot',{})
        self.assertTrue(result['readiness']['before']['ready']);self.assertFalse(result['readiness']['after']['ready']);self.assertFalse(result['interaction_available'])
    async def test_lock_between_text_chunks_stops_without_replay(self):
        snapshot=await self.device.call('android_snapshot',{});send=self.transport.send;inputs=[]
        async def lock_after_input(action,**args):
            result=await send(action,**args)
            if args['command'].startswith('input '):inputs.append(args['command']);self.transport.readiness=LOCKED_DUMP
            return result
        self.transport.send=lock_after_input
        with self.assertRaises(ValueError):await self.device.call('android_type',{'snapshot_id':snapshot['snapshot_id'],'ref':'n0','text':'a%sb'})
        self.assertEqual(len(inputs),1);self.assertFalse(self.device.snapshot_id)

if __name__=='__main__':unittest.main()
