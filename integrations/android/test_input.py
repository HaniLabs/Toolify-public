import base64,subprocess,unittest,xml.etree.ElementTree as ET
from integrations.android.bridge import Device,CheckedMobileTransport
from cua_sandbox.interfaces.mobile import Mobile
from integrations.android.test_readiness import READY_DUMP

class Transport:
    def __init__(self):
        self.commands=[];self.failure=False;self.readiness=READY_DUMP;self.ime='com.example.ime/.Keyboard'
        self.xml='<hierarchy><node package="org.workflow.fixture" class="android.widget.EditText" enabled="true" focused="true" password="false" text="" bounds="[10,50][700,150]"/><node package="org.workflow.fixture" class="android.widget.ScrollView" enabled="true" scrollable="true" bounds="[10,200][700,1000]"/></hierarchy>'
    async def send(self,action,**args):
        command=args['command'];self.commands.append(command)
        if 'uiautomator dump' in command:out='<?xml version="1.0"?>'+self.xml
        elif command=='dumpsys window policy':out=self.readiness
        elif command=='settings get secure default_input_method':out=self.ime
        else:out='boot'
        return {'returncode':1 if self.failure and command.startswith('input ') else 0,'stdout':out}
    async def screenshot(self):return b'PNG fixture'
    async def get_screen_size(self):return {'width':1080,'height':1920}

class NativeInput(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.transport=Transport();self.device=Device(self.transport,Mobile(CheckedMobileTransport(self.transport)),'org.workflow.fixture','test','boot')
    async def snapshot(self):return await self.device.call('android_snapshot',{})
    async def test_literal_text_preflight_and_single_use(self):
        snap=await self.snapshot();text="O'Reilly $(printf BAD); %s 50% \\\""
        await self.device.call('android_type',{'snapshot_id':snap['snapshot_id'],'ref':'n0','text':text})
        commands=[s for s in self.transport.commands if s.startswith('input ')]
        decoded=''
        for command in commands:
            r=subprocess.run(['/bin/sh','-c','input(){ printf "%s\\0" "$@"; }; '+command],capture_output=True,check=True)
            parts=r.stdout.split(b'\0');self.assertEqual(parts[0],b'text');self.assertEqual(len(parts),3)
            decoded+=parts[1].decode().replace('%s',' ')
        self.assertEqual(decoded,text)
        self.assertEqual(sum('uiautomator dump' in s for s in self.transport.commands),2)
        with self.assertRaises(ValueError):await self.device.call('android_type',{'snapshot_id':snap['snapshot_id'],'ref':'n0','text':'again'})
    async def test_changed_focus_password_and_foreign_window_refuse_dispatch(self):
        original=self.transport.xml
        for changed in [original.replace('focused="true"','focused="false"'),original.replace('password="false"','password="true"'),original.replace('org.workflow.fixture','foreign.app')]:
            self.transport.xml=original;snap=await self.snapshot();self.transport.xml=changed
            with self.assertRaises(ValueError):await self.device.call('android_type',{'snapshot_id':snap['snapshot_id'],'ref':'n0','text':'private'})
        self.assertFalse(any(c.startswith('input ') for c in self.transport.commands))
    async def test_keyboard_has_no_refs_and_system_dialog_still_refuses(self):
        self.transport.xml=self.transport.xml.replace('</hierarchy>','<node package="com.example.ime" enabled="true" bounds="[0,1100][1080,1920]"/></hierarchy>')
        snap=await self.snapshot();self.assertTrue(snap['interaction_available'])
        tree=ET.fromstring(base64.b64decode(snap['artifacts'][0]['data']))
        self.assertIsNone(list(tree.iter('node'))[-1].get('workflow-ref'))
        self.transport.xml=self.transport.xml.replace('com.example.ime','android')
        self.assertFalse((await self.snapshot())['interaction_available'])
    async def test_transport_exception_does_not_expose_typed_command(self):
        snap=await self.snapshot();original=self.transport.send
        async def send(action,**args):
            if args.get('command','').startswith('input '):
                raise subprocess.TimeoutExpired(['adb','shell',args['command']],15)
            return await original(action,**args)
        self.transport.send=send
        with self.assertRaises(RuntimeError) as caught:
            await self.device.call('android_type',{'snapshot_id':snap['snapshot_id'],'ref':'n0','text':'private-input'})
        self.assertNotIn('private-input',str(caught.exception))
        self.assertEqual(self.device.snapshot_id,'')

    async def test_partial_text_failure_does_not_replay(self):
        snap=await self.snapshot();original=self.transport.send;calls=[]
        async def send(action,**args):
            if args.get('command','').startswith('input '):
                calls.append(args['command'])
                if len(calls)==2:return {'returncode':1,'stdout':''}
            return await original(action,**args)
        self.transport.send=send
        with self.assertRaises(RuntimeError):
            await self.device.call('android_type',{'snapshot_id':snap['snapshot_id'],'ref':'n0','text':'a%s%s'})
        self.assertEqual(len(calls),2)
        self.assertEqual(self.device.snapshot_id,'')
        self.assertFalse(self.device.refs)

    async def test_bounds_keys_scroll_and_failed_delivery(self):
        for text in ['','a\n','é','x'*1025,'%s'*16]:
            snap=await self.snapshot()
            with self.assertRaises(ValueError):await self.device.call('android_type',{'snapshot_id':snap['snapshot_id'],'ref':'n0','text':text})
        for key,code in [('enter',66),('backspace',67)]:
            snap=await self.snapshot();await self.device.call('android_key',{'snapshot_id':snap['snapshot_id'],'ref':'n0','key':key});self.assertIn('input keyevent '+str(code),self.transport.commands)
        snap=await self.snapshot();await self.device.call('android_scroll',{'snapshot_id':snap['snapshot_id'],'ref':'n1','direction':'down'})
        self.assertIn('input swipe 355 840 355 360 400',self.transport.commands)
        snap=await self.snapshot();await self.device.call('android_scroll',{'snapshot_id':snap['snapshot_id'],'ref':'n1','direction':'up'})
        self.assertIn('input swipe 355 360 355 840 400',self.transport.commands)
        snap=await self.snapshot();self.transport.failure=True
        with self.assertRaises(RuntimeError):await self.device.call('android_type',{'snapshot_id':snap['snapshot_id'],'ref':'n0','text':'private'})
        self.assertEqual(self.device.snapshot_id,'')

if __name__=='__main__':unittest.main()
