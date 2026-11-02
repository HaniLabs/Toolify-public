import asyncio
import struct
import unittest
from unittest.mock import patch
from cua_sandbox.interfaces.mobile import Mobile
from integrations.android.attached_transport import AttachedTransport, MAX_OUTPUT, inventory, endpoint

BOOT='12345678-1234-1234-1234-123456789abc'

class BoundTransportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.commands=[];self.shells=[];self.clients=set();self.mode='normal';self.boot=BOOT
        self.rows=b'phone device usb:1-2 model:Test transport_id:7\n'
        self.server=await asyncio.start_server(self.handle,'127.0.0.1',0)
        self.address='127.0.0.1:'+str(self.server.sockets[0].getsockname()[1])
        self.transport=AttachedTransport(self.address,'phone',7)

    async def asyncTearDown(self):
        await self.transport.disconnect()
        self.server.close();await self.server.wait_closed()
        for writer in list(self.clients):writer.close()
        await asyncio.sleep(.01)

    async def request(self,reader):
        size=int(await reader.readexactly(4),16)
        value=(await reader.readexactly(size)).decode()
        self.commands.append(value);return value

    async def handle(self,reader,writer):
        self.clients.add(writer)
        try:
            request=await self.request(reader)
            if request.startswith('host:transport-id:'):
                assert request=='host:transport-id:7'
                writer.write(b'OKAY');await writer.drain()
                shell=await self.request(reader);self.shells.append(shell)
                assert shell.startswith('shell,v2,raw:')
                writer.write(b'OKAY');await writer.drain()
                assert await reader.readexactly(5)==struct.pack('<BI',4,0)
                command=shell.removeprefix('shell,v2,raw:')
                if command=='cat /proc/sys/kernel/random/boot_id':body=self.boot.encode()+b'\n'
                else:
                    guard=f'if [ "$(cat /proc/sys/kernel/random/boot_id)" != "{self.boot}" ]; then exit 125; fi; '
                    if not command.startswith(guard):
                        writer.write(struct.pack('<BI',3,1)+b'\x7d');await writer.drain();return
                    command=command.removeprefix(guard)
                    if command=='getprop sys.boot_completed':body=b'1\n'
                    elif command=='cat /proc/sys/kernel/random/boot_id':body=self.boot.encode()+b'\n'
                    elif command=='wm size':body=b'Physical size: 1080x1920\n'
                    elif command=='screencap -p':body=b'\x89PNG fake protocol fixture'
                    else:body=b'output'
                if self.mode=='hang':await reader.read();return
                if self.mode=='oversize':writer.write(struct.pack('<BI',1,MAX_OUTPUT+1))
                elif self.mode=='bad-exit':writer.write(struct.pack('<BI',3,0))
                elif self.mode=='bad-kind':writer.write(struct.pack('<BI',5,0))
                elif self.mode=='truncated':writer.write(struct.pack('<BI',1,99)+b'short')
                elif self.mode=='packets':writer.write(struct.pack('<BI',1,0)*4096)
                elif self.mode=='nonzero':writer.write(struct.pack('<BI',3,1)+b'\x01')
                else:
                    # Interleaved stdout/stderr with a one-byte exit code.
                    wire=struct.pack('<BI',1,len(body))+body+struct.pack('<BI',2,4)+b'note'+struct.pack('<BI',3,1)+b'\0'
                    for chunk in [wire[:3],wire[3:9],wire[9:]]:
                        writer.write(chunk);await writer.drain()
            else:
                body=b'0029' if request=='host:version' else self.rows
                writer.write(b'OKAY'+f'{len(body):04x}'.encode()+body)
            await writer.drain()
        except (asyncio.IncompleteReadError,ConnectionError):pass
        finally:
            writer.close()
            try:await writer.wait_closed()
            except ConnectionError:pass
            self.clients.discard(writer)

    async def test_real_cua_mobile_contract_without_subprocess_or_env_source(self):
        with patch('subprocess.run',side_effect=AssertionError('must not execute adb')):
            await self.transport.connect()
            await Mobile(self.transport).tap(20,30)
            await Mobile(self.transport).back()
            self.assertEqual(await self.transport.get_screen_size(),{'width':1080,'height':1920})
            self.assertTrue((await self.transport.screenshot()).startswith(b'\x89PNG'))
        self.assertEqual(self.transport.boot_id,BOOT)
        self.assertTrue(any(s.endswith('input tap 20 30') for s in self.shells))
        self.assertTrue(any(s.endswith('input keyevent 4') for s in self.shells))
        self.assertTrue(all('.cua_env' not in s for s in self.shells))
        self.assertEqual(self.commands.count('host:devices-l'),5)
        await self.transport.disconnect()
        with self.assertRaises(RuntimeError):await Mobile(self.transport).back()
        with self.assertRaises(RuntimeError):await self.transport.connect()

    async def test_default_refuses_emulator_before_device_command(self):
        self.rows=b'emulator-5554 device transport_id:7\n'
        self.transport=AttachedTransport(self.address,'emulator-5554',7)
        with self.assertRaisesRegex(RuntimeError,'USB'):await self.transport.connect()
        self.assertFalse(self.shells)

    async def test_reboot_guard_and_transport_replacement_fence(self):
        await self.transport.connect();self.boot='abcdefab-1234-1234-1234-123456789abc'
        with self.assertRaises(RuntimeError):await Mobile(self.transport).tap(1,2)
        self.assertTrue(self.transport._closed)
        self.assertEqual(len(self.shells),3)

    async def test_disappeared_id_or_changed_usb_prevents_dispatch(self):
        for rows in [b'phone device usb:1-2 transport_id:8\n',b'phone unauthorized usb:1-2 transport_id:7\n',b'phone device usb:2-3 transport_id:7\n']:
            self.rows=b'phone device usb:1-2 transport_id:7\n'
            self.transport=AttachedTransport(self.address,'phone',7);await self.transport.connect()
            count=len(self.shells);self.rows=rows
            with self.assertRaises(RuntimeError):await Mobile(self.transport).tap(1,2)
            self.assertEqual(count,len(self.shells));self.assertTrue(self.transport._closed)

    async def test_malformed_responses_fence_transport(self):
        for mode in ['oversize','bad-exit','bad-kind','truncated','packets']:
            self.mode='normal';self.transport=AttachedTransport(self.address,'phone',7);await self.transport.connect()
            self.mode=mode
            with self.assertRaises((RuntimeError,asyncio.IncompleteReadError)):
                await self.transport.send('shell',command='dumpsys battery')
            self.assertTrue(self.transport._closed,mode)

    async def test_observed_command_failure_allows_fresh_read_without_retry(self):
        await self.transport.connect();self.mode='nonzero';count=len(self.shells)
        with self.assertRaises(RuntimeError):await Mobile(self.transport).tap(1,2)
        self.assertFalse(self.transport._closed);self.assertEqual(count+1,len(self.shells))
        self.mode='normal'
        self.assertEqual((await self.transport.get_screen_size())['width'],1080)

    async def test_cancel_and_timeout_close_socket_and_refuse_future_commands(self):
        for cancel in [True,False]:
            self.mode='normal';self.transport=AttachedTransport(self.address,'phone',7);await self.transport.connect();self.mode='hang'
            task=asyncio.create_task(self.transport._adb_cmd_async('shell','dumpsys battery',timeout=.05 if not cancel else 15))
            await asyncio.sleep(.02)
            if cancel:task.cancel()
            with self.assertRaises((asyncio.CancelledError,TimeoutError)):await task
            self.assertTrue(self.transport._closed)
            with self.assertRaises(RuntimeError):await Mobile(self.transport).back()

    async def test_root_multitouch_forwarding_rejected_without_wire_traffic(self):
        await self.transport.connect();count=len(self.commands)
        with self.assertRaises(ValueError):await self.transport.send('multitouch_gesture',fingers=[])
        with self.assertRaises(RuntimeError):await self.transport.forward_tunnel(80)
        with self.assertRaises(RuntimeError):self.transport._adb_cmd('root')
        self.assertEqual(count,len(self.commands))

class ParserTests(unittest.TestCase):
    def test_address(self):
        for value in ['localhost:5037','192.0.2.1:5037','127.0.0.1:0','127.0.0.1:05037','[::1%en0]:5037','127.0.0.1:65536']:
            with self.assertRaises(ValueError):endpoint(value)
        self.assertEqual(endpoint('[::1]:5037'),('::1',5037))
    def test_ambiguous_inventory(self):
        for value in [b'a device transport_id:7\nb device transport_id:7\n',b'a device\na offline',b'a device usb:x usb:y',b'a device transport_id:0',b'a device\x1b',b'a device transport_id:01',b'a device serial:another',b'x'*65536]:
            with self.assertRaises(RuntimeError):inventory(value)

if __name__=='__main__':unittest.main()
