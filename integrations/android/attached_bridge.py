#!/usr/bin/env python3
"""Private USB Cua bridge. External device/server ownership is never acquired."""
import asyncio
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import sys
import time

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from integrations.android.bridge import Device, PACKAGE, emit, CheckedMobileTransport
from integrations.android.local import WORK
from integrations.android.attached_transport import AttachedTransport, inventory, endpoint
from cua_sandbox.interfaces.mobile import Mobile

METHOD='attached-android-local-control-release-v1'


def checkpoint(state, value):
    state.mkdir(mode=0o700,parents=True,exist_ok=True)
    path=state/'attachment.json';temp=state/'attachment.json.tmp'
    with temp.open('w') as out:
        os.chmod(temp,0o600)
        json.dump({**value,'recorded_ns':time.time_ns()},out)
        out.flush();os.fsync(out.fileno())
    os.replace(temp,path)
    fd=os.open(state,os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)


def validate_serial(serial):
    if not 0<len(serial)<=256 or any(ord(c)<33 or ord(c)>126 for c in serial) or serial.startswith('emulator-') or ':' in serial or '._adb-tls-' in serial:
        raise ValueError('An exact USB device serial is required')


async def run(state, package, address, serial, shared):
    if not PACKAGE.fullmatch(package):raise ValueError('Invalid configured package')
    endpoint(address)
    parent=os.getppid();task=asyncio.current_task();loop=asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM,task.cancel)
    reader=asyncio.StreamReader(limit=32768)
    await loop.connect_read_pipe(lambda:asyncio.StreamReaderProtocol(reader),sys.stdin)
    emit({'result':{'lifecycle':'cancellation-ready-v1'}})
    if await reader.readline()!=b'{"start":true}\n':return 0
    transport=None;inflight=False;uncertain=False;binding={}
    async def watch():
        while True:
            await asyncio.sleep(.25)
            if os.getppid()!=parent:task.cancel();return
    watcher=asyncio.create_task(watch())
    try:
        checkpoint(shared,{'phase':'active','serial':serial,'state_directory':str(state)})
        checkpoint(state,{'phase':'preparing','serial':serial})
        probe=AttachedTransport(address,serial,1)
        try:
            async with asyncio.timeout(3):rows=inventory(await probe._host('host:devices-l'))
        finally:await probe.disconnect()
        matches=[r for r in rows if r['serial']==serial and r['state']=='device' and r.get('usb') and r.get('transport_id')]
        if len(matches)!=1:raise RuntimeError('Configured authorized USB device unavailable')
        transport=AttachedTransport(address,serial,int(matches[0]['transport_id']))
        await transport.connect()
        binding={'serial':serial,'transport_id':transport.transport_id,'usb':transport.usb,'boot_id':transport.boot_id,'package':package,'cua_version':'0.9.1','runtime':'external-usb','control_pid':os.getpid(),'device_lease_held':True,'device_and_server_owned':False,'account_isolation':'owner-declared single shared device; authentication not verified'}
        checkpoint(state,{'phase':'ready','binding':binding})
        device=Device(transport,Mobile(CheckedMobileTransport(transport)),package,serial,transport.boot_id)
        emit({'result':binding})
        while line:=await reader.readline():
            request=json.loads(line)
            if set(request)-{'tool','arguments'} or not isinstance(request.get('tool'),str) or not isinstance(request.get('arguments',{}),dict):raise ValueError('Invalid device operation request')
            checkpoint(state,{'phase':'dispatching','operation':request['tool'],'binding':binding})
            inflight=True
            try:
                result=await device.call(request['tool'],request.get('arguments',{}))
                checkpoint(state,{'phase':'acknowledged','operation':request['tool'],'binding':binding})
                inflight=False
                emit({'result':result})
            except Exception:
                uncertain=transport._closed
                checkpoint(state,{'phase':'failed','operation':request['tool'],'binding':binding,'outcome_unknown':uncertain})
                inflight=False
                emit({'error':'Attached Android operation failed; fresh observation or owner recovery required'})
                if uncertain:break
    except asyncio.CancelledError:
        uncertain=uncertain or inflight
    except Exception:
        uncertain=uncertain or inflight
        emit({'error':'USB attachment unavailable or stopped; no server/device lifecycle action was performed'})
    finally:
        watcher.cancel()
        if transport:await transport.disconnect()
        checkpoint(state,{'phase':'closed','binding':binding,'outcome_unknown':uncertain,'device_and_server_retained':True})
        checkpoint(shared,{'phase':'uncertain' if uncertain else 'released','serial':serial,'state_directory':str(state),'outcome_unknown':uncertain})
    return 76 if uncertain else 0


def main():
    os.umask(0o077)
    cleanup=len(sys.argv)==4 and sys.argv[1]=='--verify-cleanup'
    if not cleanup and len(sys.argv)!=5:raise ValueError('Expected state, package, existing ADB address and USB serial')
    state=Path(sys.argv[2] if cleanup else sys.argv[1]).resolve()
    serial=sys.argv[3] if cleanup else sys.argv[4];validate_serial(serial)
    directory=WORK/'attached-leases';directory.mkdir(mode=0o700,parents=True,exist_ok=True)
    # Same serial across service roots and ADB endpoints shares a kernel lease.
    key=hashlib.sha256(serial.encode()).hexdigest()
    path=directory/(key+'.lock');shared=directory/key
    with path.open('a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            emit({'error':'Configured Android device is already leased'});return 75
        if cleanup:
            emit({'result':{'method':METHOD,'state_directory':str(state),'serial':serial,'device_lease_held':True,'local_control_released':True,'device_commands_issued':False,'limitations':['cooperating helpers in this installation only','external device processes and prior action outcome not verified','owner device-readiness assurance required; no action replay']}})
            # The coordinator first durably saves its receipt. Only its explicit
            # commit releases the shared uncertainty marker; EOF alone cannot.
            line=sys.stdin.buffer.readline(32769)
            if not line:return 0
            if len(line)>32768 or json.loads(line)!={'tool':'android_cleanup_commit','arguments':{}}:
                raise ValueError('Invalid cleanup commit')
            checkpoint(shared,{'phase':'released','serial':serial,'state_directory':str(state),'basis':'owner readiness assurance and cooperating local-control lease; no device outcome proof'})
            emit({'result':{'committed':True}})
            sys.stdin.buffer.read(1)
            return 0
        marker=shared/'attachment.json'
        if marker.exists():
            # Unknown/malformed state refuses admission. A killed helper leaves
            # active state behind even after the kernel lease has disappeared.
            raw=marker.read_bytes()
            if len(raw)>16384:raise ValueError('Oversized serial checkpoint')
            previous=json.loads(raw)
            if previous.get('phase')!='released' or previous.get('serial')!=serial:
                emit({'error':'Prior USB control outcome requires owner cleanup verification'});return 76
        return asyncio.run(run(state,sys.argv[2],sys.argv[3],serial,shared))

if __name__=='__main__':
    try:code=main()
    except Exception:
        emit({'error':'USB helper configuration or checkpoint failure'});code=1
    raise SystemExit(code)
