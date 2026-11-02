#!/usr/bin/env python3
"""Real, bounded Cua Android Settings check; not the main service Android API."""
import asyncio
import fcntl
import hashlib
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from integrations.android.local import WORK, configure, make_overlay, listeners


def battery_target(xml):
    root = ET.fromstring(xml)
    matches = [n for n in root.iter('node') if n.get('text') == 'Battery'
               and n.get('package') == 'com.android.settings']
    if len(matches) != 1:
        raise RuntimeError('Exactly one observed Settings Battery label required')
    bounds = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', matches[0].get('bounds', ''))
    if not bounds:
        raise RuntimeError('Missing observed target bounds')
    x1, y1, x2, y2 = map(int, bounds.groups())
    if not (0 <= x1 < x2 <= 1080 and 0 <= y1 < y2 <= 1920):
        raise RuntimeError('Target not visible in measured device viewport')
    return (x1 + x2) // 2, (y1 + y2) // 2


async def verify():
    configure()
    make_overlay()
    # Import after CUA_HOME is set: Cua resolves its AVD root at import time.
    from cua_sandbox.runtime.android_emulator import AndroidEmulatorRuntime
    from cua_sandbox.image import Image
    from cua_sandbox.transport.adb import ADBTransport
    from cua_sandbox.interfaces.mobile import Mobile
    import importlib.metadata
    if importlib.metadata.version('cua-sandbox') != '0.9.1':
        raise RuntimeError('Unvalidated Cua SDK version')
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(('127.0.0.1', 5039))  # Refuse to take over an existing ADB server.
    evidence = WORK / 'evidence' / str(time.time_ns())
    evidence.mkdir(parents=True)
    report = {'status': 'running', 'evidence_directory': str(evidence), 'checks': {},
              'scope': 'owned local emulator; Cua SDK Mobile/ADB; Android Settings',
              'main_service_integrated': False, 'grpc_control': 'unused; Cua override suppressed; JWT requested if service enabled',
              'omissions': ['USB and remote hosts', 'account leases and API/MCP',
                            'encrypted product journal', 'saved Go workflow and outcome validation',
                            'network or application-internal interception', 'causal attribution']}
    checks = report['checks']
    adb = WORK / 'sdk/platform-tools/adb'
    server_log = (evidence / 'adb-server.log').open('wb')
    server = subprocess.Popen([str(adb), '-L', 'tcp:localhost:5039', 'server', 'nodaemon'],
                              stdout=server_log, stderr=subprocess.STDOUT)
    runtime = AndroidEmulatorRuntime(memory_mb=2048, cpu_count=2, device_id='pixel', headless=True)
    transport = None
    owned = None
    name = 'workflow-android-verification'
    async def shell(command):
        result = await transport.send('shell', command=command)
        if result['returncode'] != 0:
            raise RuntimeError('Fixed Android observation failed: ' + result['stderr'][:200])
        return result['stdout']
    def save(name, data):
        if isinstance(data, str):
            data = data.encode()
        if len(data) > 2 * 1024 * 1024:
            raise RuntimeError('Evidence exceeds 2 MiB artifact limit')
        (evidence / name).write_bytes(data)
        return {'file': name, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
    async def snapshot(label):
        # UIAutomator can have a null accessibility root just after Android boot.
        # Retry observation only; never replay the action to hide an uncertain result.
        for attempt in range(3):
            png = await transport.screenshot()
            report.setdefault('artifacts', []).append(save(f'{label}-{attempt}.png', png))
            try:
                dump_path = '/data/local/tmp/workflow-ui-' + uuid.uuid4().hex + '.xml'
                # UIAutomator sometimes exits zero on a null root. A unique path
                # prevents a previous dump from turning that failure into stale success.
                xml = await shell(f'uiautomator dump {dump_path} >/dev/null && cat {dump_path}')
                await shell(f'rm -f {dump_path}')
                xml = xml[xml.index('<?xml'):]
                ET.fromstring(xml)
                report['artifacts'].append(save(label + '.xml', xml))
                # Capture the display again after UIAutomator has observed settled native state.
                report['artifacts'].append(save(label + '.png', await transport.screenshot()))
                report.setdefault('snapshots', {})[label] = label + '.png'
                return xml
            except RuntimeError as error:
                if 'null root node' not in str(error) or attempt == 2:
                    raise
                report.setdefault('observation_retries', []).append({'snapshot': label,
                    'attempt': attempt + 1, 'reason': 'UIAutomator null root after boot'})
                await asyncio.sleep(3)
    try:
        for _ in range(50):
            if server.poll() is not None:
                raise RuntimeError('Owned ADB server exited')
            try:
                checks['adb_listeners'] = listeners(server.pid)
                break
            except RuntimeError:
                await asyncio.sleep(.1)
        else:
            raise RuntimeError('Private ADB listener unavailable')
        print('Starting Cua Android emulator', flush=True)
        info = await runtime.start(Image.android(), name)
        owned = runtime._proc
        if not owned or owned.poll() is not None:
            raise RuntimeError('Owned emulator is not alive')
        checks['emulator_listeners'] = listeners(owned.pid)
        if any(a.endswith(f':{info.grpc_port}') for a in checks['emulator_listeners']):
            raise RuntimeError('Cua unauthenticated gRPC override remains listening')
        launch_log = (WORK / 'emulator.log').read_text(errors='replace')
        grpc_lines = [line for line in launch_log.splitlines() if 'Started GRPC server' in line]
        if grpc_lines and not all('127.0.0.1:' in line and 'jwt' in line.lower() for line in grpc_lines):
            raise RuntimeError('Unexpected control gRPC service configuration')
        checks['grpc_startup'] = grpc_lines
        checks['additional_loopback_services'] = 'recorded; service identities not established'
        serial = f'emulator-{runtime.adb_port-1}'
        transport = ADBTransport(serial=serial, sdk_root=str(WORK / 'sdk'))
        await transport.connect()
        mobile = Mobile(transport)
        boot = (await shell('cat /proc/sys/kernel/random/boot_id')).strip()
        report.update(serial=serial, boot_id=boot, emulator_pid=owned.pid,
                      runtime={**info.__dict__, 'grpc_port': None}, cua_sandbox='0.9.1')
        checks['boot_completed'] = (await shell('getprop sys.boot_completed')).strip() == '1'
        if not checks['boot_completed']:
            raise RuntimeError('Cua runtime returned before Android completed boot')
        checks['android_release'] = (await shell('getprop ro.build.version.release')).strip()
        checks['android_api'] = (await shell('getprop ro.build.version.sdk')).strip()
        if checks['android_release'] != '14' or checks['android_api'] != '34':
            raise RuntimeError('Unexpected Android image')
        checks['settings_launch'] = (await shell('am start -S -f 0x10008000 -a android.settings.SETTINGS')).strip()
        await asyncio.sleep(2)
        print('Capturing initial Settings state', flush=True)
        before = await snapshot('before')
        pid = (await shell('pidof com.android.settings')).strip()
        if not re.fullmatch(r'[1-9][0-9]*', pid):
            raise RuntimeError('Settings process is ambiguous')
        # Device clock sample is not a calibrated cross-host clock mapping.
        report['clock_sample'] = {'host_before_ns': time.time_ns(),
            'device': (await shell('date +%s; cat /proc/uptime')).strip(),
            'host_after_ns': time.time_ns(), 'uncertainty': 'unmeasured'}
        x, y = battery_target(before)
        report['action'] = {'type': 'cua_mobile_tap', 'x': x, 'y': y,
                            'grounding': 'before.xml exact Settings Battery text and bounds',
                            'host_start_ns': time.time_ns()}
        await mobile.tap(x, y)
        report['action']['host_end_ns'] = time.time_ns()
        await asyncio.sleep(2)
        print('Capturing Battery outcome and bounded process log', flush=True)
        after = await snapshot('after')
        battery = await shell('dumpsys battery')
        report['artifacts'].append(save('battery.txt', battery))
        level = re.search(r'^\s*level: (\d+)\s*$', battery, re.M)
        labels = [n.get('text', '') for n in ET.fromstring(after).iter('node')]
        if not level or not any(re.fullmatch(r'\s*' + level[1] + r'\s*%\s*', label) for label in labels):
            raise RuntimeError('Battery screen does not match independent battery service state')
        # A fresh Battery page contains Battery usage; the original Settings list does not.
        if not any('Battery usage' in label for label in labels):
            raise RuntimeError('Tap did not navigate to the Battery page')
        checks['battery_ui_matches_service'] = True
        checks['battery_percent'] = int(level[1])
        log = await shell(f'logcat -d -t 200 --pid={pid} -v epoch')
        report['artifacts'].append(save('settings-logcat.txt', log))
        checks['logcat'] = {'pid': int(pid), 'boot_id': boot, 'serial': serial,
                            'bytes': len(log.encode()), 'max_records_requested': 200,
                            'coverage': 'retained process log; may predate action; not causal proof'}
        if (await shell('pidof com.android.settings')).strip() != pid or (await shell('cat /proc/sys/kernel/random/boot_id')).strip() != boot:
            raise RuntimeError('Device boot or Settings process changed during observation')
        checks['scope_stable'] = True
        report['status'] = 'passed'
    except BaseException as error:
        report.update(status='failed', error=f'{type(error).__name__}: {error}')
        raise
    finally:
        if transport:
            await transport.disconnect()
        # Cua owns the exact spawned process and its device lifecycle.
        owned = owned or runtime._proc
        await runtime.stop(name)
        if owned:
            try:
                owned.wait(timeout=10)
            except subprocess.TimeoutExpired:
                report.update(status='failed', cleanup_error='Emulator still alive')
            checks['owned_emulator_exited'] = owned.poll() is not None
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)
        checks['owned_adb_server_exited'] = server.poll() is not None
        server_log.close()
        if (WORK / 'emulator.log').exists():
            report.setdefault('artifacts', []).append(save('emulator.log', (WORK / 'emulator.log').read_bytes()))
        (evidence / 'report.json').write_text(json.dumps(report, indent=2))
        output = ROOT / 'outputs/android-checks.json'
        output.parent.mkdir(exist_ok=True)
        output.write_text(json.dumps(report, indent=2))
        print(json.dumps({'status': report['status'], 'report': str(output)}), flush=True)
    if report['status'] != 'passed':
        raise RuntimeError('Android verification did not pass')


if __name__ == '__main__':
    WORK.mkdir(parents=True, exist_ok=True)
    with (WORK / 'verification.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        asyncio.run(verify())
