#!/usr/bin/env python3
"""Private JSON-lines bridge to pinned Cua Android SDK. No arbitrary shell API."""
import asyncio
import base64
import fcntl
import importlib.metadata
import json
import os
from pathlib import Path
import re
import signal
import shlex
import socket
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from integrations.android.local import WORK, configure, make_overlay, listeners
from integrations.android.readiness import parse_readiness

CLEANUP_VERIFIED = True
LIMIT = 2 << 20
PACKAGE = re.compile(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+')


def emit(value):
    print(json.dumps(value, separators=(',', ':')), flush=True)


def artifact(kind, data, **metadata):
    if isinstance(data, str):
        data = data.encode()
    if len(data) > LIMIT:
        raise RuntimeError('Android artifact exceeds 2 MiB admission limit')
    return {'kind': kind, 'data': base64.b64encode(data).decode(), **metadata}


class CheckedMobileTransport:
    """Preserve Cua control delivery, but refuse a reported shell failure."""
    def __init__(self, transport):self.transport = transport
    async def send(self, action, **params):
        try:
            result = await self.transport.send(action, **params)
        except Exception:
            # Owned Cua ADB timeouts can include the full shell command. Keep
            # typed values out of bridge errors and the ordinary action journal.
            raise RuntimeError('Cua Android input command failed; outcome requires fresh observation') from None
        if action != 'shell' or not isinstance(result,dict) or result.get('returncode') != 0:
            raise RuntimeError('Cua Android input command failed; outcome requires fresh observation')
        return result


class Device:
    def __init__(self, transport, mobile, package, serial, boot, app_guard=None, proxy_guard=None):
        self.transport, self.mobile, self.package = transport, mobile, package
        self.app_guard = app_guard
        self.proxy_guard = proxy_guard
        self.serial, self.boot = serial, boot
        self.refs, self.snapshot_id, self.targets = {}, '', {}

    async def shell(self, command):
        result = await self.transport.send('shell', command=command)
        if result.get('returncode') != 0:
            # Do not leak shell output or app text into searchable error metadata.
            raise RuntimeError('Android command failed')
        return result['stdout']

    async def scope(self):
        boot = (await self.shell('cat /proc/sys/kernel/random/boot_id')).strip()
        if boot != self.boot:
            raise RuntimeError('Device rebooted; start a new capture')
        if self.app_guard:
            try:
                await self.app_guard.check()
            except BaseException:
                self.refs, self.snapshot_id, self.targets = {}, "", {}
                raise
        if self.proxy_guard:
            try: await self.proxy_guard.check()
            except BaseException:
                self.refs, self.snapshot_id, self.targets = {}, "", {}
                raise
        scope = {'serial': self.serial, 'boot_id': self.boot, 'package': self.package}
        if self.proxy_guard: scope['http_proxy'] = self.proxy_guard.binding
        if self.app_guard: scope['apk_sha256'] = self.app_guard.digest
        return scope

    async def readiness(self):
        return parse_readiness(await self.shell('dumpsys window policy'))

    async def require_ready(self):
        try:
            if not (await self.readiness())['ready']:
                raise ValueError('Android control requires an observed awake, unlocked display; owner action or supported readiness observation required')
        except BaseException:
            self.refs, self.snapshot_id, self.targets = {}, '', {}
            raise

    async def call(self, op, args):
        scope = await self.scope()
        if op == 'android_launch':
            if args:
                raise ValueError('android_launch accepts no arguments')
            self.refs, self.snapshot_id, self.targets = {}, '', {}
            await self.require_ready()
            output = await self.shell('cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER ' + self.package)
            component = output.strip().splitlines()[-1]
            if not re.fullmatch(re.escape(self.package) + r'/[A-Za-z0-9_.$]+', component):
                raise RuntimeError('Configured app has no supported launcher activity')
            await self.shell('am start -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -f 0x10008000 -n ' + shlex.quote(component))
            return {'scope': scope, 'launched': True}
        if op == 'android_snapshot':
            if args:
                raise ValueError('android_snapshot accepts no arguments')
            self.refs, self.snapshot_id, self.targets = {}, '', {}
            readiness_before = await self.readiness()
            for attempt in range(3):
                path = '/data/local/tmp/workflow-ui-' + uuid.uuid4().hex + '.xml'
                try:
                    result = await self.transport.send('shell', command=f'uiautomator dump {path} >/dev/null && cat {path}')
                except RuntimeError:
                    result = {'returncode': 1}
                if result.get('returncode') == 0 and '<?xml' in result.get('stdout', ''):
                    xml = result['stdout'][result['stdout'].index('<?xml'):]
                    await self.shell(f'rm -f {path}')
                    break
                if attempt == 2:
                    raise RuntimeError('Fresh native UI unavailable after three observations')
                await asyncio.sleep(3)
            if len(xml.encode()) > LIMIT:
                raise RuntimeError('Native UI exceeds admission limit')
            tree = ET.fromstring(xml)
            size = await self.transport.get_screen_size()
            apps = {n.get('package') for n in tree.iter('node') if n.get('package') and n.get('package') != 'com.android.systemui'}
            # The selected IME may appear alongside the app in a UI dump. It
            # supplies no actionable refs; every other foreign window still
            # makes this diagnostic-only, including Android system dialogs.
            keyboard = None
            if apps - {self.package}:
                selected = (await self.shell('settings get secure default_input_method')).strip()
                candidate = selected.partition('/')[0]
                if PACKAGE.fullmatch(candidate) and candidate != self.package:
                    keyboard = candidate
                    apps.discard(candidate)
            png = await self.transport.screenshot()
            readiness_after = await self.readiness()
            interactive = apps == {self.package} and readiness_before['ready'] and readiness_after['ready']
            refs, targets = {}, {}
            snapshot_id = uuid.uuid4().hex if interactive else ''
            for i, node in enumerate(tree.iter('node')):
                bounds = re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]', node.get('bounds', ''))
                if not interactive or node.get('package') != self.package or node.get('enabled') != 'true' or not bounds:
                    continue
                x1, y1, x2, y2 = map(int, bounds.groups())
                if 0 <= x1 < x2 <= size['width'] and 0 <= y1 < y2 <= size['height']:
                    ref = f'n{i}'
                    refs[ref] = ((x1+x2)//2, (y1+y2)//2)
                    targets[ref] = dict(node.attrib)
                    node.set('workflow-ref', ref)
            raw = ET.tostring(tree, encoding='utf-8', xml_declaration=True)
            self.refs, self.snapshot_id, self.targets = refs, snapshot_id, targets
            return {'scope': scope, 'snapshot_id': snapshot_id, 'nodes': len(refs),
                    'interaction_available': interactive, 'foreground_packages': sorted(apps),
                    'readiness': {'before': readiness_before, 'after': readiness_after},
                    'excluded_keyboard_package': keyboard,
                    'observation_attempts': attempt+1, 'size': size,
                    'artifacts': [artifact('android.ui', raw), artifact('ui.screenshot', png)],
                    'limitations': ['sequential XML and PNG; not atomic', 'UI can change after observation']}
        if op in ('android_tap', 'android_back'):
            expected = {'snapshot_id', 'ref'} if op == 'android_tap' else {'snapshot_id'}
            if set(args) != expected or not self.snapshot_id or args.get('snapshot_id') != self.snapshot_id:
                raise ValueError('Current native snapshot required; binding is coordinator-owned')
            if op == 'android_tap' and args.get('ref') not in self.refs:
                raise ValueError('Unknown observed native ref')
            point = self.refs.get(args.get('ref'))
            self.refs, self.snapshot_id, self.targets = {}, '', {}
            await self.require_ready()
            if op == 'android_tap':
                await self.mobile.tap(*point)
            else:
                await self.mobile.back()
            return {'scope': scope, 'issued': True, 'outcome': 'requires fresh observation'}
        if op in ('android_type', 'android_key', 'android_scroll'):
            argument = {'android_type':'text', 'android_key':'key', 'android_scroll':'direction'}[op]
            if set(args) != {'snapshot_id','ref',argument} or not self.snapshot_id or args.get('snapshot_id') != self.snapshot_id or args.get('ref') not in self.targets:
                raise ValueError('Current observed Android target required')
            target = self.targets[args['ref']]
            if op in ('android_type','android_key'):
                if target.get('class') != 'android.widget.EditText' or target.get('focused') != 'true' or target.get('password') != 'false':
                    raise ValueError('A focused non-password EditText is required')
            elif target.get('scrollable') != 'true':
                raise ValueError('An observed scrollable container is required')
            if op == 'android_type':
                text = args['text']
                if not isinstance(text,str) or not 1 <= len(text) <= 1024 or any(not 32 <= ord(c) <= 126 for c in text):
                    raise ValueError('Pinned Cua text input supports 1..1024 printable ASCII characters')
                # Android input interprets %s as a space. Split the literal pair
                # across Cua calls; protect apostrophes inside Cua's shell quotes.
                chunks = re.split(r'(?<=%)(?=s)', text)
                if len(chunks) > 16:raise ValueError('Text exceeds 16 Cua input chunks')
            elif op == 'android_key' and args['key'] not in ('enter','backspace'):
                raise ValueError('Only Enter and Backspace are supported')
            elif op == 'android_scroll' and args['direction'] not in ('up','down'):
                raise ValueError('Only vertical content scrolling is supported')
            try:
                # Reobserve before dispatch and require the same unique target,
                # including focus, text and bounds. This is not an atomic UI lock.
                fresh = await self.call('android_snapshot', {})
                identity = ('package','resource-id','class','bounds','focused','enabled','password','scrollable','text','content-desc')
                matches = [n for n in self.targets.values() if all(n.get(k)==target.get(k) for k in identity)]
                if not fresh['interaction_available'] or len(matches) != 1:
                    raise ValueError('Observed Android target changed; take a new snapshot')
                self.refs, self.snapshot_id, self.targets = {}, '', {}
                if op == 'android_type':
                    for chunk in chunks:
                        await self.require_ready()
                        await self.mobile.type_text(chunk.replace("'", "'\"'\"'"))
                elif op == 'android_key':
                    await self.require_ready()
                    if args['key'] == 'enter':await self.mobile.enter()
                    else:await self.mobile.backspace()
                else:
                    await self.require_ready()
                    x1,y1,x2,y2 = map(int,re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]',target['bounds']).groups())
                    if y2-y1 < 80 or x2-x1 < 40:raise ValueError('Scrollable target is too small')
                    x=(x1+x2)//2;top=y1+(y2-y1)//5;bottom=y2-(y2-y1)//5
                    start,end=(bottom,top) if args['direction']=='down' else (top,bottom)
                    await self.mobile.swipe(x,start,x,end,duration_ms=400)
                return {'scope':scope,'issued':True,'outcome':'requires fresh observation',
                        'preflight_observation':True,'artifacts':fresh['artifacts'],
                        'limitations':['UI can change between preflight and delivery','typing uses the current caret or selection; no automatic retry','printable ASCII input only; password fields refused']}
            finally:
                self.refs, self.snapshot_id, self.targets = {}, '', {}
        if op == 'android_battery':
            if args or self.package != 'com.android.settings':
                raise ValueError('android_battery requires configured Settings and no arguments')
            raw = await self.shell('dumpsys battery')
            if len(raw.encode()) > 32768:
                raise RuntimeError('Battery diagnostic exceeds admission limit')
            values = {}
            for name in ['level', 'scale', 'status']:
                matches = re.findall(r'^\s*' + name + r': ([0-9]+)\s*$', raw, re.M)
                if len(matches) != 1:
                    raise RuntimeError('Battery service schema unavailable or ambiguous')
                values[name] = int(matches[0])
            if values['scale'] != 100 or not 0 <= values['level'] <= 100 or values['status'] not in range(1, 6):
                raise RuntimeError('Battery service values outside measured contract')
            await self.scope()
            return {'scope': scope, 'source': 'Android battery service diagnostic',
                    'artifacts': [artifact('android.battery', json.dumps({**values, 'raw': raw}))],
                    'limitations': ['read-only fixed service diagnostic', 'no app-internal causality or authentication proof']}
        if op == 'android_logcat':
            if args:
                raise ValueError('android_logcat accepts no arguments')
            pid = (await self.shell('pidof ' + self.package)).strip()
            if not re.fullmatch(r'[1-9][0-9]*', pid):
                raise RuntimeError('Configured app process unavailable or ambiguous')
            sample = await self.shell('date +%s; cat /proc/uptime')
            log = await self.shell(f'logcat -d -t 200 --pid={pid} -v epoch')
            if (await self.shell('pidof ' + self.package)).strip() != pid:
                raise RuntimeError('App process changed during log observation')
            await self.scope()
            return {'scope': scope, 'app_process_id': int(pid), 'device_clock_sample': sample.strip(),
                    'clock_uncertainty': 'unmeasured', 'record_limit': 200,
                    'artifacts': [artifact('android.logcat', log)],
                    'limitations': ['retained log may predate action', 'no continuous capture or loss accounting', 'no causal proof']}
        raise ValueError('Unsupported Android operation')


async def main(state, package, apk_path=None, apk_digest=None):
    global CLEANUP_VERIFIED
    parent = os.getppid()
    # Admit startup only after the coordinator has observed a cancellation-ready
    # helper. EOF before admission exits without starting any device/ADB process.
    task = asyncio.current_task()
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, task.cancel)
    reader = asyncio.StreamReader(limit=32768)
    protocol = asyncio.StreamReaderProtocol(reader)
    await loop.connect_read_pipe(lambda: protocol, sys.stdin)
    emit({'result': {'lifecycle': 'cancellation-ready-v1'}})
    admission_line = await reader.readline()
    if not admission_line: return
    admission = json.loads(admission_line)
    if not isinstance(admission,dict) or admission.get('start') is not True or set(admission)-{'start','http_proxy'}:
        raise ValueError('Invalid Android startup admission')
    proxy_config = admission.get('http_proxy')
    if proxy_config is not None:
        from integrations.android.proxy import ProxyGuard, validate
        proxy_config = validate(proxy_config)
    configure()
    if apk_path is not None:
        from integrations.android.apk import AppGuard, file_digest
        if file_digest(apk_path) != apk_digest:
            raise ValueError('Stored APK digest mismatch')
    if not PACKAGE.fullmatch(package):
        raise ValueError('Invalid Android package')
    state.mkdir(parents=True, exist_ok=True)
    # Cua resolves AVD home at import; isolate persistent state under the service account environment.
    os.environ['CUA_HOME'] = str(state)
    os.environ['ANDROID_AVD_HOME'] = str(state / 'android-avd')
    required = ['emulator/emulator', 'platform-tools/adb', 'system-images/android-34/google_apis/arm64-v8a/system.img']
    if not all((WORK/'sdk'/path).is_file() for path in required):
        raise RuntimeError('Android dependencies unavailable; run the owner bootstrap first')
    make_overlay()
    if importlib.metadata.version('cua-sandbox') != '0.9.1':
        raise RuntimeError('Unsupported Cua Android version')
    from cua_sandbox.runtime.android_emulator import AndroidEmulatorRuntime
    from cua_sandbox.transport.adb import ADBTransport
    from cua_sandbox.interfaces.mobile import Mobile
    from cua_sandbox.image import Image

    class CheckedTransport(ADBTransport):
        async def send(self, action, **params):
            result = await super().send(action, **params)
            # Cua Mobile otherwise drops nonzero ADB status.
            if action == 'shell' and result.get('returncode') != 0:
                raise RuntimeError('Cua Android action/observation failed')
            return result

    runtime = AndroidEmulatorRuntime(memory_mb=2048, cpu_count=2, headless=True)
    async def parent_watch():
        while True:
            await asyncio.sleep(1)
            if os.getppid() != parent:
                task.cancel()
                return
    watcher = asyncio.create_task(parent_watch())
    server = transport = owned = None
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(('127.0.0.1', 5039))
    log = (state / 'adb-server.log').open('wb')
    try:
        CLEANUP_VERIFIED = False
        server = subprocess.Popen([str(WORK/'sdk/platform-tools/adb'), '-L', 'tcp:localhost:5039', 'server', 'nodaemon'], stdout=log, stderr=log)
        for _ in range(50):
            if server.poll() is not None:
                raise RuntimeError('Owned ADB server exited')
            try:
                adb_listeners = listeners(server.pid)
                break
            except RuntimeError:
                await asyncio.sleep(.1)
        else:
            raise RuntimeError('Private ADB unavailable')
        info = await runtime.start(Image.android(), 'workflow-device')
        owned = runtime._proc
        sockets = listeners(owned.pid)
        if any(x.endswith(f':{info.grpc_port}') for x in sockets):
            raise RuntimeError('Unauthenticated Cua gRPC override remains listening')
        serial = f'emulator-{runtime.adb_port-1}'
        transport = CheckedTransport(serial=serial, sdk_root=str(WORK/'sdk'))
        await transport.connect()
        boot = (await transport.send('shell', command='cat /proc/sys/kernel/random/boot_id'))['stdout'].strip()
        ready = (await transport.send('shell', command='getprop sys.boot_completed'))['stdout'].strip()
        if ready != '1':
            raise RuntimeError('Android boot did not complete')
        proxy_guard = ProxyGuard(transport, proxy_config) if proxy_config is not None else None
        if proxy_guard: await proxy_guard.apply()
        app_guard = None
        provision = {'http_proxy': proxy_guard.binding} if proxy_guard else {}
        if apk_path is not None:
            app_guard = AppGuard(transport, package, apk_digest)
            try:
                provision.update(await app_guard.provision(apk_path, state))
            except Exception as error:
                (state/'apk-provision-failure.json').write_text(json.dumps({'type': type(error).__name__, 'reason': str(error)[:1000]}))
                raise
        device = Device(transport, Mobile(CheckedMobileTransport(transport)), package, serial, boot, app_guard, proxy_guard)
        emit({'result': {'emulator_pid': owned.pid, 'serial': serial, 'boot_id': boot, 'package': package,
                         'cua_version': '0.9.1', 'listeners': sockets, 'adb_listeners': adb_listeners,
                         'grpc_control': 'not exposed; original override removed', **provision}})
        while line := await reader.readline():
            try:
                request = json.loads(line)
                result = await device.call(request['tool'], request.get('arguments', {}))
                emit({'result': result})
            except (Exception,) as error:
                emit({'error': str(error)[:300]})
    finally:
        watcher.cancel()
        if transport:
            await transport.disconnect()
        owned = owned or runtime._proc
        try:
            await runtime.stop('workflow-device')
            if owned:
                owned.wait(timeout=10)
        finally:
            if server:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(timeout=5)
            log.close()
        CLEANUP_VERIFIED = True


if __name__ == '__main__':
    os.umask(0o077)
    if len(sys.argv) not in (3, 5):
        raise SystemExit('Expected private state path and configured package')
    with (WORK/'verification.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            emit({'error': 'Local Android host is already leased'})
            raise SystemExit(75)
        try:
            if sys.argv[1] == '--verify-cleanup':
                from cleanup import verify
                emit({'result': verify(Path(sys.argv[2]))})
                # Keep the global host lease until the coordinator commits or dies.
                sys.stdin.buffer.read(1)
            else:
                asyncio.run(main(Path(sys.argv[1]).resolve(), sys.argv[2], Path(sys.argv[3]) if len(sys.argv)==5 else None, sys.argv[4] if len(sys.argv)==5 else None))
        except asyncio.CancelledError:
            raise SystemExit(0)
        except Exception as error:
            if sys.argv[1] == "--verify-cleanup" and isinstance(error, RuntimeError):
                emit({"error": str(error)[:300]})
                raise SystemExit(74)
            # Full runtime details stay in private logs; fail closed over the protocol.
            emit({'error': 'Android runtime stopped or unavailable; inspect private runtime logs'})
            raise SystemExit(74 if CLEANUP_VERIFIED else 1)
