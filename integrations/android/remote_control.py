"""Host-owned Cua attachment under a restricted authenticated SSH command.

Internal transport protocol only. Product remote capture admission is separate.
The installation-wide USB lease/marker is shared with local attached_bridge.
"""
import asyncio
import fcntl
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import signal

from integrations.android.attached_bridge import checkpoint, validate_serial
from integrations.android.attached_transport import AttachedTransport, inventory
from integrations.android.bridge import Device, CheckedMobileTransport
from integrations.android.local import WORK
from cua_sandbox.interfaces.mobile import Mobile

PROTOCOL = 'workflow-android-control-v1'
IDLE_SECONDS = 45
TOOLS = {'android_launch', 'android_snapshot', 'android_tap', 'android_back', 'android_type', 'android_key', 'android_scroll', 'android_logcat', 'android_battery'}
DEVICE_ID = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}')
PACKAGE = re.compile(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+')


def validate_devices(devices):
    if not isinstance(devices, dict) or not 1 <= len(devices) <= 16:
        raise ValueError('One to sixteen explicit device mappings required')
    serials = set()
    for name, target in devices.items():
        if not DEVICE_ID.fullmatch(name) or not isinstance(target, dict) or set(target) != {'serial', 'package'}:
            raise ValueError('Invalid device mapping')
        validate_serial(target['serial'])
        if target['serial'] in serials or not isinstance(target['package'], str) or len(target['package']) > 200 or not PACKAGE.fullmatch(target['package']):
            raise ValueError('Duplicate serial or invalid package')
        serials.add(target['serial'])


def request_binding(cfg, request):
    if not isinstance(request, dict) or set(request) != {'protocol', 'nonce', 'host_id', 'device_id', 'session_id'}:
        raise ValueError('Invalid control request')
    if request['protocol'] != PROTOCOL or request['host_id'] != cfg['host_id'] or not isinstance(request['nonce'], str) or not re.fullmatch('[a-f0-9]{64}', request['nonce']) or not isinstance(request['session_id'], str) or not re.fullmatch('[a-f0-9]{32}', request['session_id']) or not isinstance(request['device_id'], str) or not DEVICE_ID.fullmatch(request['device_id']):
        raise ValueError('Invalid control identity')
    return {k: request[k] for k in ['protocol', 'nonce', 'host_id', 'device_id', 'session_id']}


def previous_record(shared):
    path = shared / 'attachment.json'
    if not path.exists():
        return None
    raw = path.read_bytes()
    if len(raw) > 16384:
        raise ValueError('Oversized device checkpoint')
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError('Invalid device checkpoint')
    return value


async def control(cfg, request, reader, send, *, cleanup=False):
    """send receives a JSON envelope; reader is bounded by the host entrypoint."""
    identity = request_binding(cfg, request)
    def reply(seq, **value):
        send({**identity, 'seq': seq, **value})
    if importlib.metadata.version('cua-sandbox') != '0.9.1':
        reply(0, refused='cua_version_unverified');return 75
    target = cfg.get('devices', {}).get(identity['device_id'])
    if target is None:
        reply(0, refused='device_not_authorized');return 75
    serial, package = target['serial'], target['package']
    key = hashlib.sha256(serial.encode()).hexdigest()
    directory = WORK / 'attached-leases';directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    shared = directory / key
    state = WORK / 'remote-control' / identity['session_id']
    owner = {k: identity[k] for k in ['host_id', 'device_id', 'session_id']}
    owner['package'] = package
    with (directory / (key + '.lock')).open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            reply(0, refused='device_busy');return 75
        previous = previous_record(shared)
        tombstone_only = False
        if cleanup:
            matching = previous and previous.get('serial') == serial and previous.get('remote_owner') == owner and previous.get('phase') in {'active', 'dispatching', 'pending_receipt', 'uncertain', 'released'}
            if not matching:
                # An earlier control command may still be delayed before this
                # lease. Fence its exact session durably before certifying an
                # absent admission; never replace another session's marker.
                session_record = previous_record(state)
                reusable_tombstone = session_record and session_record.get('serial') == serial and session_record.get('remote_owner') == owner and session_record.get('phase') in {'cleanup_pending', 'released'} and session_record.get('never_admitted') is True
                shared_idle = previous is None or previous.get('serial') == serial and previous.get('phase') == 'released'
                if not shared_idle or state.exists() and not reusable_tombstone:
                    reply(0, refused='matching_remote_ownership_required');return 75
                checkpoint(state, {'phase':'cleanup_pending', 'serial':serial, 'remote_owner':owner, 'never_admitted':True})
                tombstone_only = True
        elif previous and (previous.get('phase') != 'released' or previous.get('serial') != serial):
            reply(0, refused='prior_device_outcome_unresolved');return 75
        elif state.exists():
            reply(0, refused='session_id_already_used');return 75

        def record(phase, seq, **extra):
            value={'phase':phase, 'serial':serial, 'state_directory':str(state), 'remote_owner':owner, 'remote_seq':seq, 'last_operation':last_operation, **extra}
            # The shared marker is authoritative across local/remote helpers.
            checkpoint(shared, value)
            checkpoint(state, value)

        last_operation = None
        transport = None
        admitted = False
        released = False
        seq = 0
        actions = 0
        try:
            if cleanup:
                reply(0, result={'method':'remote-android-host-control-release-v1', 'remote_owner':owner, 'device_lease_held':True, 'device_commands_issued':False, 'previous_phase':'never_admitted' if tombstone_only else previous['phase'], 'delayed_admission_fenced':tombstone_only, 'limitations':['cooperating helpers in this host installation only', 'owner must inspect device and reconcile prior effects; no outcome proof or action replay']})
            else:
                # Durable intent precedes inventory selection and every device
                # command. All non-explicit exits leave this marker fenced.
                admitted = True
                record('active', 0)
                probe = AttachedTransport(cfg['adb_address'], serial, 1)
                try:
                    async with asyncio.timeout(3):
                        rows = inventory(await probe._host('host:devices-l'))
                finally:
                    await probe.disconnect()
                matches=[r for r in rows if r['serial']==serial and r['state']=='device' and r.get('usb') and r.get('transport_id')]
                if len(matches)!=1:
                    raise RuntimeError('Configured device unavailable')
                transport=AttachedTransport(cfg['adb_address'], serial, int(matches[0]['transport_id']))
                await transport.connect()
                device=Device(transport, Mobile(CheckedMobileTransport(transport)), package, serial, transport.boot_id)
                binding={'serial':serial, 'transport_id':transport.transport_id, 'usb':transport.usb, 'boot_id':transport.boot_id, 'package':package, 'cua_version':'0.9.1', 'runtime':'remote-usb', 'remote_owner':owner, 'device_lease_held':True, 'device_and_server_owned':False, 'host_control_pid':os.getpid(), 'account_isolation':'owner-declared shared device; authentication not verified'}
                reply(0, result=binding)
            while True:
                # Heartbeats may keep an idle attachment alive, but a lost
                # connection cannot hold a silent lease without bound.
                line=await asyncio.wait_for(reader.readline(), IDLE_SECONDS)
                if not line:
                    return 0 if cleanup else 76
                if len(line)>32768 or not line.endswith(b'\n'):
                    raise ValueError('Oversized control request')
                command=json.loads(line)
                if not isinstance(command,dict) or set(command)!={'seq','ack','session_id','tool','arguments'} or type(command['seq']) is not int or command['seq']!=seq+1 or type(command['ack']) is not int or command['ack']!=seq or command['session_id']!=identity['session_id'] or not isinstance(command['arguments'],dict):
                    raise ValueError('Invalid sequence or receipt acknowledgement')
                seq=command['seq']
                if seq>10000:
                    raise ValueError('Protocol request limit exceeded')
                tool,args=command['tool'],command['arguments']
                if tool=='remote_ping' and not args:
                    if not cleanup:
                        record('active',seq,receipt_acknowledged=True)
                    reply(seq,result={'alive':True});continue
                if cleanup:
                    if tool!='remote_cleanup_commit' or args or released:
                        raise ValueError('Invalid cleanup commit')
                    if tombstone_only:
                        checkpoint(state, {'phase':'released', 'serial':serial, 'remote_owner':owner, 'never_admitted':True, 'remote_seq':seq})
                    else:
                        record('released',seq,basis='owner device-readiness assurance and host lease; prior outcome not independently verified')
                    released=True
                    reply(seq,result={'committed':True});continue
                if tool=='remote_release' and not args:
                    await transport.disconnect()
                    record('released',seq,basis='explicit release after acknowledgement of preceding protocol reply')
                    released=True
                    reply(seq,result={'released':True,'device_and_server_retained':True})
                    return 0
                if not isinstance(tool,str) or tool not in TOOLS or actions>=100:
                    raise ValueError('Unsupported device operation or action bound')
                actions+=1
                last_operation=tool
                record('dispatching',seq,operation=tool)
                async with asyncio.timeout(90):
                    result=await device.call(tool,args)
                record('pending_receipt',seq,operation=tool)
                reply(seq,result=result)
        except BaseException:
            # An SSH loss, deadline or malformed sequence never replays an
            # operation or implies a dispatched action had no effect.
            try:reply(seq,error='remote_control_uncertain' if admitted else 'remote_cleanup_unavailable')
            except Exception:pass
            return 76
        finally:
            if transport:
                await transport.disconnect()
            if admitted and not released:
                record('uncertain',seq,outcome_unknown=True)


async def serve(cfg, request, *, cleanup=False):
    import sys
    loop=asyncio.get_running_loop();task=asyncio.current_task()
    loop.add_signal_handler(signal.SIGTERM,task.cancel)
    reader=asyncio.StreamReader(limit=32768)
    await loop.connect_read_pipe(lambda:asyncio.StreamReaderProtocol(reader),sys.stdin)
    def send(value):
        data=json.dumps(value,separators=(',',':'))
        if len(data.encode())>8<<20:raise ValueError('Control reply exceeds limit')
        sys.stdout.write(data+'\n');sys.stdout.flush()
    async with asyncio.timeout(1800 if not cleanup else 30):
        return await control(cfg,request,reader,send,cleanup=cleanup)
