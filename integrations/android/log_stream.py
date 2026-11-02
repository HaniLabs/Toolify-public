#!/usr/bin/env python3
"""Read-only logcat gap adapter for a coordinator-owned Cua emulator.
All selected processes share attachment, queue and downstream storage budgets.
"""
import asyncio
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from integrations.android.local import WORK

LINE = re.compile(r'^\s*(\d+\.\d+)\s+(\d+)\s+(\d+)\s+([VDIWEFAS])\s+.*$')
PACKAGE = re.compile(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+')
SUFFIX = re.compile(r'[A-Za-z][A-Za-z0-9_.]{0,63}')


def selected_names(package, helpers):
    if not isinstance(package, str) or len(package) > 200 or not PACKAGE.fullmatch(package):
        raise ValueError('Invalid package')
    if helpers is None: helpers = []
    if not isinstance(helpers, list) or len(helpers) > 7:
        raise ValueError('Invalid helper selection')
    if any(not isinstance(h, str) or not SUFFIX.fullmatch(h) for h in helpers) or len(set(helpers)) != len(helpers):
        raise ValueError('Invalid helper suffix')
    return [package] + [package+':'+h for h in helpers]


def unique_package_uid(raw, package):
    # Fail closed on truncated/malformed output, shared UIDs and system UIDs.
    if not raw or len(raw) > 262144: raise ValueError('Package UID unavailable')
    entries = []
    for line in raw.splitlines():
        match = re.fullmatch(r'package:([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*) uid:([0-9]+)', line)
        if not match: raise ValueError('Package UID observation malformed')
        entries.append((match[1], int(match[2])))
    found = [uid for name, uid in entries if name == package]
    if len(found) != 1 or not 10000 <= found[0] < 100000 or sum(uid == found[0] for _, uid in entries) != 1:
        raise ValueError('Private application UID required')
    return found[0]


def process_matches(cmdline, status, name, uid):
    # /proc cmdline is NUL delimited. Do not accept extra argv or prefixes.
    if cmdline.rstrip('\x00') != name: return False
    lines = [line for line in status.splitlines() if line.startswith('Uid:')]
    return len(lines) == 1 and lines[0].split()[1:] == [str(uid)] * 4


def parse_line(raw, pid, since):
    text = raw.decode('utf-8', errors='replace').rstrip('\r\n')
    match = LINE.fullmatch(text)
    if not match or int(match[2]) != pid or float(match[1]) < since:
        return None
    return {'kind': 'log', 'epoch': float(match[1]), 'pid': pid,
            'tid': int(match[3]), 'priority': match[4], 'raw': text}


def start_ticks(raw):
    fields = raw.rsplit(')', 1)[1].split()
    ticks = fields[19]
    if not ticks.isdigit(): raise ValueError('Process start identity unavailable')
    return ticks


class Observer:
    def __init__(self, shell, binding, package, names):
        self.shell, self.binding, self.package, self.names = shell, binding, package, names
        self.strict = len(names) > 1
        self.uid = None

    async def check(self):
        if await self.shell('cat /proc/sys/kernel/random/boot_id') != self.binding['boot_id']:
            raise RuntimeError('Device boot changed')
        if self.strict:
            uid = unique_package_uid(await self.shell('pm list packages -U --user 0'), self.package)
            if self.uid is not None and uid != self.uid: raise RuntimeError('Package UID changed')
            self.uid = uid

    async def identity(self, name):
        found = await self.shell('pidof '+name, True)
        if not re.fullmatch(r'[1-9][0-9]*', found): return None
        prefix = 'cat /proc/'+found+'/'
        before = await self.shell(prefix+'stat', True)
        if not before: return None  # Process exited between observations.
        ticks = start_ticks(before)
        if self.strict:
            cmdline = await self.shell(prefix+'cmdline', True)
            status = await self.shell(prefix+'status', True)
            after = await self.shell(prefix+'stat', True)
            if not process_matches(cmdline, status, name, self.uid) or not after or start_ticks(after) != ticks:
                return None
        return int(found), ticks

    def frame(self, name, target, kind):
        row = {'kind': kind, 'process_name': name}
        if self.uid is not None: row['uid'] = self.uid
        if target: row.update(pid=target[0], start_ticks=target[1])
        return row


async def launch_tracked(launch, register):
    """Cancellation during child creation still transfers ownership to cleanup."""
    pending = asyncio.create_task(launch)
    try:
        process = await asyncio.shield(pending)
    except asyncio.CancelledError:
        process = await pending
        register(process)
        raise
    register(process)
    return process


async def main():
    parent = os.getppid()
    config = json.loads(sys.stdin.buffer.readline(8192))
    binding, package = config['binding'], config['package']
    names = selected_names(package, config.get('helpers'))
    if binding['serial'] != 'emulator-5554': raise ValueError('Unsupported scope')
    pid = int(binding['emulator_pid'])
    command = subprocess.check_output(['/bin/ps', '-ww', '-p', str(pid), '-o', 'command='], text=True)
    if str(WORK/'sdk/emulator') not in command: raise ValueError('Emulator owner unavailable')
    os.environ.update(ADB_SERVER_SOCKET='tcp:5039', ANDROID_ADB_SERVER_PORT='5039', CUA_TELEMETRY_ENABLED='false')
    from cua_sandbox.transport.adb import ADBTransport
    transport = ADBTransport(serial=binding['serial'], sdk_root=str(WORK/'sdk'))
    transport._adb = transport._find_adb()  # Do not start an ADB server.
    task = asyncio.current_task()
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, lambda: task.cancel() if not task.cancelling() else None)
    reader = asyncio.StreamReader(limit=8192)
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(reader), sys.stdin)
    queue = asyncio.Queue(maxsize=128)
    missing, streams = {}, {}
    def omit(reason, count=1): missing[reason] = missing.get(reason, 0) + count
    def emit(row):
        try: queue.put_nowait(row)
        except asyncio.QueueFull: omit('helper_queue_full')
    async def publish():
        while True:
            row = await queue.get()
            if row is None: break
            await asyncio.to_thread(sys.stdout.write, json.dumps(row, separators=(',', ':'))+'\n')
            await asyncio.to_thread(sys.stdout.flush)
    publisher = asyncio.create_task(publish())
    async def watch():
        while True:
            try:
                await asyncio.wait_for(reader.read(1), timeout=1)
                task.cancel();return
            except asyncio.TimeoutError:
                if os.getppid() != parent: task.cancel();return
    watcher = asyncio.create_task(watch())
    async def shell(command, allow_empty=False):
        r = await transport.send('shell', command=command)
        if r['returncode'] != 0:
            if allow_empty: return ''
            raise RuntimeError('Scoped observation failed')
        return r['stdout'].strip()
    observer = Observer(shell, binding, package, names)
    async def stop_stream(name):
        state = streams.pop(name, None)
        if state:
            target, proc, pump = state
            if proc.returncode is None:
                proc.terminate()
                try: await asyncio.wait_for(proc.wait(), 3)
                except asyncio.TimeoutError: proc.kill();await proc.wait();omit('stream_forced_stop')
            await pump
            await queue.put(observer.frame(name, target, 'process.unbound'))
    async def consume(process, name, target, since):
        while True:
            try: raw = await process.stdout.readline()
            except ValueError: omit('oversized_log_line');return
            if not raw: return
            row = parse_line(raw, target[0], since)
            if row:
                row.update(observer.frame(name, target, 'log'));emit(row)
            elif not raw.startswith(b'---------'): omit('unparsed_or_prebinding_line')
    failure, changes = False, 0
    unavailable = set()
    try:
        await observer.check()
        await queue.put({'kind': 'ready'})
        while True:
            await observer.check()
            for name in names:
                target = await observer.identity(name)
                state = streams.get(name)
                if state and (state[1].returncode is not None or state[2].done()):
                    omit('unexpected_logcat_exit');await stop_stream(name);state = None
                if state and state[0] != target:
                    await stop_stream(name);state = None
                if target and not state:
                    changes += 1
                    if changes > 16: raise RuntimeError('Shared process attachment budget exhausted')
                    sent = time.time()
                    epoch = float(await shell('date +%s.%N'))
                    received = time.time()
                    await observer.check()
                    if await observer.identity(name) != target:
                        omit('identity_changed_during_attach');continue
                    # Fixed SDK streaming gap adapter; Cua owns all interaction.
                    def register(proc):
                        pump = asyncio.create_task(consume(proc, name, target, epoch))
                        streams[name] = target, proc, pump
                    await launch_tracked(asyncio.create_subprocess_exec(transport._adb, '-s', binding['serial'], 'logcat', '--pid='+str(target[0]), '-v', 'epoch', '-v', 'usec', '-T', '1', stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, limit=16384), register)
                    row = observer.frame(name, target, 'process.bound')
                    row.update(epoch=epoch, host_sent=sent, host_received=received)
                    # Register before any cancellable publication so shutdown
                    # always owns and joins the new reader process.
                    await queue.put(row)
                    unavailable.discard(name)
                elif not target and name not in unavailable:
                    await queue.put(observer.frame(name, None, 'process.unavailable'))
                    unavailable.add(name)
            await asyncio.sleep(1)
    except asyncio.CancelledError: pass
    except Exception:
        failure = True;omit('collector_observation_failed')
    finally:
        watcher.cancel()
        await asyncio.gather(watcher, return_exceptions=True)
        # Concurrent drain keeps the existing stop deadline independent of the
        # selected stream count. All streams feed the same bounded queue.
        results = await asyncio.gather(*(stop_stream(n) for n in list(streams)), return_exceptions=True)
        if any(isinstance(r, BaseException) for r in results):
            failure = True;omit('stream_stop_failed')
        await queue.put({'kind': 'coverage', 'missing': missing, 'failed': failure})
        await queue.put(None)
        await publisher
        await transport.disconnect()
    if failure: raise SystemExit(1)


if __name__ == '__main__':
    os.umask(0o077)
    asyncio.run(main())
