import asyncio,hashlib,json,pathlib,shutil,tempfile,uuid,unittest
from integrations.android.test_attached_transport import BoundTransportTests

ROOT=pathlib.Path(__file__).resolve().parents[2]

class AttachedBridgeLifecycle(BoundTransportTests):
    # Reuse the protocol fixture, not its transport test methods.
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.serial='unit-usb-'+uuid.uuid4().hex
        self.rows=f'{self.serial} device usb:1-2 transport_id:7\n'.encode()
        self.temp=tempfile.TemporaryDirectory();self.processes=[]
    async def asyncTearDown(self):
        for p in self.processes:
            if p.returncode is None:
                p.stdin.close()
                try:await asyncio.wait_for(p.wait(),3)
                except TimeoutError:p.kill();await p.wait()
        self.temp.cleanup()
        key=hashlib.sha256(self.serial.encode()).hexdigest()
        shutil.rmtree(ROOT/'work/android/attached-leases'/key,ignore_errors=True)
        (ROOT/'work/android/attached-leases'/(key+'.lock')).unlink(missing_ok=True)
        await super().asyncTearDown()
    async def spawn(self,name,cleanup=False):
        state=pathlib.Path(self.temp.name)/name
        args=['--verify-cleanup',str(state),self.serial] if cleanup else [str(state),'com.android.settings',self.address,self.serial]
        p=await asyncio.create_subprocess_exec(str(ROOT/'work/android/venv/bin/python'),'-u',str(ROOT/'integrations/android/attached_bridge.py'),*args,stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
        self.processes.append(p);return p,state
    async def read(self,p):return json.loads(await asyncio.wait_for(p.stdout.readline(),3))
    async def admitted(self,p):
        self.assertEqual((await self.read(p))['result']['lifecycle'],'cancellation-ready-v1')
        p.stdin.write(b'{"start":true}\n');await p.stdin.drain()
        return (await self.read(p))['result']
    async def test_global_serial_lease_and_readonly_cleanup_guard(self):
        first,state=await self.spawn('one');binding=await self.admitted(first)
        self.assertEqual(binding['serial'],self.serial);self.assertFalse(binding['device_and_server_owned'])
        second,_=await self.spawn('two');self.assertIn('leased',(await self.read(second))['error']);self.assertEqual(await second.wait(),75)
        first.stdin.close();self.assertEqual(await asyncio.wait_for(first.wait(),3),0)
        record=json.loads((state/'attachment.json').read_text());self.assertEqual(record['phase'],'closed');self.assertFalse(record['outcome_unknown'])
        calls=len(self.commands)
        cleanup,_=await self.spawn('one',True);proof=(await self.read(cleanup))['result'];self.assertTrue(proof['local_control_released']);self.assertFalse(proof['device_commands_issued'])
        self.assertEqual(calls,len(self.commands))
        blocked,_=await self.spawn('three');self.assertIn('leased',(await self.read(blocked))['error']);self.assertEqual(await blocked.wait(),75)
        cleanup.stdin.close();self.assertEqual(await cleanup.wait(),0)
    async def test_inflight_cancellation_preserves_uncertainty(self):
        p,state=await self.spawn('cancel');await self.admitted(p)
        self.mode='hang';count=len(self.shells)
        p.stdin.write(b'{"tool":"android_battery","arguments":{}}\n');await p.stdin.drain()
        for _ in range(100):
            if len(self.shells)>count:break
            await asyncio.sleep(.01)
        else:self.fail('operation not dispatched')
        p.terminate();self.assertEqual(await asyncio.wait_for(p.wait(),3),76)
        record=json.loads((state/'attachment.json').read_text());self.assertTrue(record['outcome_unknown']);self.assertTrue(record['device_and_server_retained'])
        self.assertTrue(self.server.is_serving())
        blocked,_=await self.spawn('another-root')
        self.assertIn('verification',(await self.read(blocked))['error']);self.assertEqual(await blocked.wait(),76)
        # Acquiring the proof alone cannot clear the shared durable marker.
        cleanup,_=await self.spawn('cancel',True);await self.read(cleanup)
        cleanup.stdin.close();self.assertEqual(await cleanup.wait(),0)
        blocked,_=await self.spawn('still-blocked')
        self.assertIn('verification',(await self.read(blocked))['error']);self.assertEqual(await blocked.wait(),76)
        calls=len(self.commands)
        cleanup,_=await self.spawn('cancel',True);await self.read(cleanup)
        cleanup.stdin.write(b'{"tool":"android_cleanup_commit","arguments":{}}\n');await cleanup.stdin.drain()
        self.assertTrue((await self.read(cleanup))['result']['committed'])
        self.assertEqual(calls,len(self.commands))
        cleanup.stdin.close();self.assertEqual(await cleanup.wait(),0)
        self.mode='normal'
        fresh,_=await self.spawn('recovered');await self.admitted(fresh)
        fresh.stdin.close();self.assertEqual(await fresh.wait(),0)

# Avoid running inherited test methods against this fixture's different serial.
for name in list(vars(BoundTransportTests)):
    if name.startswith('test_'):setattr(AttachedBridgeLifecycle,name,None)

if __name__=='__main__':unittest.main()
