import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from integrations.android.apk import AppGuard, file_digest

class Transport:
    def __init__(self, digest):
        self.digest=digest;self.present=False;self.calls=[];self.install_status=0;self.user='0';self.split=False
    async def _adb_cmd_async(self,*args,**kw):
        self.calls.append(args);code=0;value=''
        if args==('shell','am','get-current-user'):value=self.user
        elif args[:3]==('shell','pm','path'):
            if self.present:value='package:/data/app/~~random/org.example.test-token/base.apk'
            if self.split:value+='\npackage:/data/app/~~random/org.example.test-token/split.apk'
        elif args[:2]==('shell','sha256sum'):value=self.digest+'  '+args[-1]
        elif args[0]=='install':code=self.install_status;self.present=not code;value='Success' if not code else 'Failure'
        else:raise AssertionError(args)
        return subprocess.CompletedProcess(args,code,value.encode(),b'')

class APKGuardTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.state=Path(self.tmp.name)
        self.apk=self.state/'source.apk';self.apk.write_bytes(b'fixture transport bytes')
        self.digest=file_digest(self.apk);self.transport=Transport(self.digest);self.guard=AppGuard(self.transport,'org.example.test',self.digest)
    async def test_install_once_and_retain_same_bytes(self):
        self.assertEqual((await self.guard.provision(self.apk,self.state))['provisioning'],'installed')
        self.assertEqual((await self.guard.provision(self.apk,self.state))['provisioning'],'retained')
        calls=[x for x in self.transport.calls if x[0]=='install'];self.assertEqual(calls,[('install','--no-streaming',str(self.apk))])
        self.assertEqual(json.loads((self.state/'apk-provision.json').read_text())['sha256'],self.digest)
    async def test_uncertain_install_never_blindly_retried(self):
        self.transport.install_status=1
        with self.assertRaises(ValueError):await self.guard.provision(self.apk,self.state)
        self.transport.install_status=0
        with self.assertRaises(ValueError):await self.guard.provision(self.apk,self.state)
        self.assertEqual(sum(x[0]=='install' for x in self.transport.calls),1)
        self.transport.present=True
        self.assertEqual((await self.guard.provision(self.apk,self.state))['provisioning'],'retained')
    async def test_tampered_host_snapshot_rejected_before_device_commands(self):
        self.apk.write_bytes(b'changed')
        with self.assertRaises(ValueError):await self.guard.provision(self.apk,self.state)
        self.assertEqual(self.transport.calls,[])
    async def test_existing_mismatch_or_split_or_other_user_never_replaced(self):
        self.transport.present=True
        for field,value in [('digest','f'*64),('split',True),('user','10')]:
            before=getattr(self.transport,field);setattr(self.transport,field,value)
            with self.assertRaises(ValueError):await self.guard.provision(self.apk,self.state)
            setattr(self.transport,field,before)
        self.assertFalse(any(x[0]=='install' for x in self.transport.calls))
    async def test_removed_app_refuses_reinstall_and_dispatch(self):
        await self.guard.provision(self.apk,self.state);self.transport.present=False
        with self.assertRaises(ValueError):await self.guard.check()
        with self.assertRaises(ValueError):await self.guard.provision(self.apk,self.state)
        self.assertEqual(sum(x[0]=='install' for x in self.transport.calls),1)
    async def test_invalid_provision_marker_refuses_before_install(self):
        marker=self.state/'apk-provision.json'
        for content in ['{}', json.dumps({'sha256':'f'*64,'state':'observed-installed'})]:
            marker.write_text(content)
            with self.assertRaises(ValueError):await self.guard.provision(self.apk,self.state)
        self.assertFalse(any(x[0]=='install' for x in self.transport.calls))
    async def test_every_device_action_checks_app_binding(self):
        from integrations.android.bridge import Device
        from integrations.android.test_input import Transport as UITransport
        self.transport.present=True
        ui=UITransport();device=Device(ui,None,'org.example.test','serial','boot',self.guard)
        device.refs={'old':(1,1)};device.snapshot_id='old'
        # app replaced after a valid binding, before public action dispatch
        self.transport.digest='f'*64
        with self.assertRaises(ValueError):await device.call('android_launch',{})
        self.assertFalse(any(x.startswith('am start') for x in ui.commands))
        self.assertEqual(device.refs,{});self.assertEqual(device.snapshot_id,'')

if __name__=='__main__':unittest.main()
