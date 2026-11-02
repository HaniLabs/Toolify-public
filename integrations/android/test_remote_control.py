import asyncio
import hashlib
import json
import uuid
from unittest.mock import patch
from integrations.android.test_attached_bridge import AttachedBridgeLifecycle
from integrations.android import remote_control as rc

HOST_ID='12345678-1234-1234-1234-123456789abc'

class RemoteControlTests(AttachedBridgeLifecycle):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.tasks=[];self.calls=[];self.hang=False
        outer=self
        class StubDevice:
            def __init__(self,*args):pass
            async def call(self,tool,args):
                outer.calls.append((tool,args))
                if outer.hang:await asyncio.Future()
                return {'fixture_result':tool}
        self.patch=patch.object(rc,'Device',StubDevice);self.patch.start()
        self.cfg={'host_id':HOST_ID,'adb_address':self.address,'devices':{'phone':{'serial':self.serial,'package':'com.android.settings'}}}
    async def asyncTearDown(self):
        for task in self.tasks:
            if not task.done():task.cancel()
        await asyncio.gather(*self.tasks,return_exceptions=True)
        self.patch.stop()
        # Every remote session directory below is verifier-owned.
        import shutil
        for task in self.tasks:
            request=getattr(task,'request',None)
            if request:shutil.rmtree(rc.WORK/'remote-control'/request['session_id'],ignore_errors=True)
        await super().asyncTearDown()
    async def remote(self,session=None,cleanup=False,drop_seq=None):
        request={'protocol':rc.PROTOCOL,'nonce':'a'*64,'host_id':HOST_ID,'device_id':'phone','session_id':session or uuid.uuid4().hex}
        reader=asyncio.StreamReader(limit=32768);queue=asyncio.Queue()
        def send(value):
            if value['seq']==drop_seq:raise BrokenPipeError()
            queue.put_nowait(value)
        task=asyncio.create_task(rc.control(self.cfg,request,reader,send,cleanup=cleanup));task.request=request;self.tasks.append(task)
        first=await asyncio.wait_for(queue.get(),3)
        return task,reader,queue,request,first
    def command(self,reader,request,seq,tool,ack=None):
        reader.feed_data((json.dumps({'seq':seq,'ack':seq-1 if ack is None else ack,'session_id':request['session_id'],'tool':tool,'arguments':{}})+'\n').encode())
    def marker(self):
        key=hashlib.sha256(self.serial.encode()).hexdigest()
        return json.loads((rc.WORK/'attached-leases'/key/'attachment.json').read_text())
    async def test_remote_release_requires_matching_receipt(self):
        task,reader,queue,request,first=await self.remote()
        self.assertEqual(first['result']['runtime'],'remote-usb')
        self.command(reader,request,1,'android_battery')
        result=await queue.get();self.assertEqual(result['seq'],1);self.assertEqual(self.marker()['phase'],'pending_receipt')
        self.command(reader,request,2,'remote_release',ack=0)
        self.assertEqual(await task,76);self.assertEqual(self.marker()['phase'],'uncertain');self.assertEqual(len(self.calls),1)
    async def test_remote_orderly_release_and_session_reuse_refusal(self):
        task,reader,queue,request,_=await self.remote()
        self.command(reader,request,1,'android_battery');await queue.get()
        self.command(reader,request,2,'remote_release');self.assertTrue((await queue.get())['result']['released'])
        self.assertEqual(await task,0);self.assertEqual(self.marker()['phase'],'released')
        again,_,_,_,refusal=await self.remote(request['session_id']);self.assertEqual(refusal['refused'],'session_id_already_used');self.assertEqual(await again,75)
    async def test_remote_eof_fences_local_and_remote_until_committed_cleanup(self):
        task,reader,_,request,_=await self.remote();reader.feed_eof();self.assertEqual(await task,76)
        denied,_,_,_,refusal=await self.remote();self.assertEqual(refusal['refused'],'prior_device_outcome_unresolved');await denied
        local,_=await self.spawn('local-after-remote');self.assertIn('verification',(await self.read(local))['error']);self.assertEqual(await local.wait(),76)
        count=len(self.commands)
        guard,greader,_,_,proof=await self.remote(request['session_id'],True)
        self.assertTrue(proof['result']['device_lease_held']);self.assertEqual(len(self.commands),count)
        local,_=await self.spawn('local-while-guard');self.assertIn('leased',(await self.read(local))['error']);self.assertEqual(await local.wait(),75)
        greader.feed_eof();self.assertEqual(await guard,0);self.assertEqual(self.marker()['phase'],'uncertain')
        wrong,_,_,_,refusal=await self.remote(cleanup=True);self.assertEqual(refusal['refused'],'matching_remote_ownership_required');await wrong
        guard,greader,queue,grequest,_=await self.remote(request['session_id'],True)
        self.command(greader,grequest,1,'remote_cleanup_commit');self.assertTrue((await queue.get())['result']['committed']);self.assertEqual(len(self.commands),count)
        greader.feed_eof();self.assertEqual(await guard,0);self.assertEqual(self.marker()['phase'],'released')
        fresh,freader,queue,frequest,_=await self.remote();self.command(freader,frequest,1,'remote_release');await queue.get();self.assertEqual(await fresh,0)
    async def test_remote_lost_response_keeps_uncertainty_without_replay(self):
        task,reader,_,request,_=await self.remote(drop_seq=1)
        self.command(reader,request,1,'android_battery');self.assertEqual(await task,76)
        self.assertEqual(self.marker()['phase'],'uncertain');self.assertEqual(len(self.calls),1)
    async def test_remote_inflight_cancellation_is_durable(self):
        task,reader,_,request,_=await self.remote();self.hang=True;self.command(reader,request,1,'android_battery')
        for _ in range(100):
            if self.calls:break
            await asyncio.sleep(.005)
        self.assertEqual(self.marker()['phase'],'dispatching');task.cancel();self.assertEqual(await task,76);self.assertEqual(self.marker()['phase'],'uncertain')
    async def test_remote_idle_expiry_fences_without_device_actions(self):
        with patch.object(rc,'IDLE_SECONDS',.05):
            task,_,_,_,_=await self.remote();self.assertEqual(await asyncio.wait_for(task,1),76)
        self.assertEqual(self.calls,[]);self.assertEqual(self.marker()['phase'],'uncertain')

    async def test_never_admitted_cleanup_fences_delayed_control_even_when_abandoned(self):
        count=len(self.commands)
        guard,reader,_,request,proof=await self.remote(cleanup=True)
        self.assertTrue(proof['result']['delayed_admission_fenced'])
        self.assertEqual(proof['result']['previous_phase'],'never_admitted')
        reader.feed_eof();self.assertEqual(await guard,0)
        delayed,_,_,_,refusal=await self.remote(request['session_id'])
        self.assertEqual(refusal['refused'],'session_id_already_used');await delayed
        self.assertEqual(len(self.commands),count)
        guard,reader,queue,again,_=await self.remote(request['session_id'],True)
        self.command(reader,again,1,'remote_cleanup_commit');self.assertTrue((await queue.get())['result']['committed'])
        reader.feed_eof();self.assertEqual(await guard,0)
        delayed,_,_,_,refusal=await self.remote(request['session_id'])
        self.assertEqual(refusal['refused'],'session_id_already_used');await delayed
        self.assertEqual(len(self.commands),count)

    async def test_absent_session_cleanup_preserves_another_released_marker(self):
        task,reader,queue,request,_=await self.remote()
        self.command(reader,request,1,'remote_release');await queue.get();self.assertEqual(await task,0)
        before=self.marker();count=len(self.commands)
        guard,reader,queue,request,proof=await self.remote(cleanup=True)
        self.assertTrue(proof['result']['delayed_admission_fenced'])
        self.command(reader,request,1,'remote_cleanup_commit');await queue.get()
        reader.feed_eof();self.assertEqual(await guard,0)
        self.assertEqual(self.marker(),before);self.assertEqual(len(self.commands),count)

    async def test_tombstone_foreign_ownership_and_corruption_are_refused(self):
        guard,reader,_,request,_=await self.remote(cleanup=True)
        reader.feed_eof();await guard
        path=rc.WORK/'remote-control'/request['session_id']/'attachment.json'
        record=json.loads(path.read_text());record['remote_owner']['device_id']='different'
        path.write_text(json.dumps(record))
        denied,_,_,_,refusal=await self.remote(request['session_id'],True)
        self.assertEqual(refusal['refused'],'matching_remote_ownership_required');await denied
