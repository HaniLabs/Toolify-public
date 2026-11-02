import unittest
from integrations.android.bridge import Device
from integrations.android.test_readiness import READY_DUMP

class Fake:
    def __init__(self):
        self.commands=[]
    async def send(self, action, **params):
        self.commands.append(params['command'])
        return {'returncode':0,'stdout':READY_DUMP if params['command']=='dumpsys window policy' else 'boot','stderr':''}
    async def tap(self,*args):
        self.commands.append(('tap',args))
    async def back(self):
        self.commands.append(('back',))

class DeviceAuthority(unittest.IsolatedAsyncioTestCase):
    async def test_fresh_ref_single_use_and_no_arbitrary_shell(self):
        fake=Fake();device=Device(fake,fake,'com.android.settings','emulator-5554','boot')
        device.snapshot_id='snapshot';device.refs={'n1':(10,20)}
        with self.assertRaises(ValueError):
            await device.call('android_tap',{'snapshot_id':'stale','ref':'n1'})
        with self.assertRaises(ValueError):
            await device.call('shell',{'command':'arbitrary'})
        await device.call('android_tap',{'snapshot_id':'snapshot','ref':'n1'})
        self.assertIn(('tap',(10,20)),fake.commands)
        with self.assertRaises(ValueError):
            await device.call('android_tap',{'snapshot_id':'snapshot','ref':'n1'})
    async def test_boot_change_refuses_action(self):
        fake=Fake();device=Device(fake,fake,'com.android.settings','emulator-5554','old-boot')
        with self.assertRaises(RuntimeError):
            await device.call('android_launch',{})
        self.assertEqual(fake.commands,['cat /proc/sys/kernel/random/boot_id'])


class DiagnosticUI(unittest.IsolatedAsyncioTestCase):
    async def test_system_dialog_is_protected_but_not_actionable(self):
        class Transport(Fake):
            async def send(self, action, **params):
                command=params['command'];self.commands.append(command)
                if 'uiautomator dump' in command:
                    return {'returncode':0,'stdout':'<?xml version="1.0"?><hierarchy><node package="android" text="Private dialog" enabled="true" bounds="[0,0][100,100]"/></hierarchy>'}
                return {'returncode':0,'stdout':'boot'}
            async def get_screen_size(self):return {'width':1080,'height':1920}
            async def screenshot(self):return b'PNG test bytes'
        transport=Transport();device=Device(transport,transport,'com.android.settings','emulator-5554','boot')
        result=await device.call('android_snapshot',{})
        self.assertFalse(result['interaction_available'])
        self.assertEqual(result['snapshot_id'],'')
        self.assertEqual(result['nodes'],0)
        self.assertEqual(len(result['artifacts']),2)
        with self.assertRaises(ValueError):await device.call('android_tap',{'snapshot_id':'fake','ref':'n0'})


class BatteryRead(unittest.IsolatedAsyncioTestCase):
    async def test_fixed_read_and_strict_scope_and_schema(self):
        class Battery(Fake):
            payload = 'level: 73\nscale: 100\nstatus: 3\n'
            async def send(self, action, **params):
                self.commands.append(params['command'])
                return {'returncode':0,'stdout':self.payload if params['command']=='dumpsys battery' else 'boot'}
        transport=Battery();device=Device(transport,transport,'com.android.settings','emulator-5554','boot')
        result=await device.call('android_battery',{})
        self.assertEqual(result['artifacts'][0]['kind'],'android.battery')
        self.assertNotIn('level',result)
        with self.assertRaises(ValueError):await device.call('android_battery',{'command':'reset'})
        device.package='other.app'
        with self.assertRaises(ValueError):await device.call('android_battery',{})
        device.package='com.android.settings'
        for raw in ['level: 73\nscale: 1\nstatus: 3\n','level: 101\nscale: 100\nstatus: 3\n','level: 1\nlevel: 2\nscale: 100\nstatus: 3\n']:
            transport.payload=raw
            with self.assertRaises(RuntimeError):await device.call('android_battery',{})

if __name__=='__main__':unittest.main()

class LauncherArgument(unittest.IsolatedAsyncioTestCase):
    async def test_observed_nested_activity_is_literal_shell_argument(self):
        import subprocess
        class Transport(Fake):
            async def send(self,action,**params):
                command=params['command']
                if command=='dumpsys window policy':return {'returncode':0,'stdout':READY_DUMP}
                if command.startswith('cmd package'):
                    return {'returncode':0,'stdout':'com.example/.Outer$Inner\n'}
                if command.startswith('am start'):
                    result=subprocess.run(['/bin/sh','-c','am(){ printf "%s\\n" "$@"; }; '+command],capture_output=True,text=True,env={'Inner':'Unexpected','PATH':'/usr/bin:/bin'})
                    self.argument=result.stdout.splitlines()[-1]
                    return {'returncode':result.returncode,'stdout':result.stdout}
                return {'returncode':0,'stdout':'boot'}
        transport=Transport()
        device=Device(transport,transport,'com.example','fixture','boot')
        await device.call('android_launch',{})
        self.assertEqual(transport.argument,'com.example/.Outer$Inner')
