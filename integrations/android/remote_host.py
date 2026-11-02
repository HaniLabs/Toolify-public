#!/usr/bin/env python3
"""Restricted SSH host verbs; control requires explicit device mappings.

Install as an OpenSSH authorized_keys forced command with restrict. Host config
is private and local to that host. SSH_ORIGINAL_COMMAND is a fixed protocol verb.
"""
import asyncio
import importlib.metadata
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from integrations.android.attached_transport import AttachedTransport, endpoint, inventory

PROTOCOL = 'workflow-android-host-v1'
COMMAND = PROTOCOL + ' inventory'


def configuration(path):
    p = Path(path)
    before = p.lstat()
    if not p.is_absolute() or not stat.S_ISREG(before.st_mode) or before.st_mode & 0o077:
        raise ValueError('Private regular host configuration required')
    with p.open('rb') as f:
        after = os.fstat(f.fileno())
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino) or not stat.S_ISREG(after.st_mode) or after.st_mode & 0o077:
            raise ValueError('Host configuration changed')
        raw = f.read(16385)
    if len(raw) > 16384:
        raise ValueError('Host configuration exceeds limit')
    value = json.loads(raw)
    if not isinstance(value, dict) or set(value) not in ({'host_id', 'adb_address'}, {'host_id', 'adb_address', 'devices'}) or not isinstance(value['host_id'], str) or not re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', value['host_id']):
        raise ValueError('Invalid host configuration')
    endpoint(value['adb_address'])
    if 'devices' in value:
        from integrations.android.remote_control import validate_devices
        validate_devices(value['devices'])
    return value


async def observe(cfg, request):
    if not isinstance(request, dict) or set(request) != {'protocol', 'nonce'} or request['protocol'] != PROTOCOL or not isinstance(request['nonce'], str) or not re.fullmatch('[a-f0-9]{64}', request['nonce']):
        raise ValueError('Invalid inventory request')
    version = importlib.metadata.version('cua-sandbox')
    if version != '0.9.1':
        raise RuntimeError('Unverified Cua dependency')
    # Constructing this transport does not connect/select a device. Only the
    # two explicitly allowed host services below are used; never connect().
    probe = AttachedTransport(cfg['adb_address'], 'inventory-only', 1)
    try:
        async with asyncio.timeout(3):
            server_version = await probe._host('host:version')
            if server_version != b'0029':
                raise RuntimeError('Unverified ADB version')
            raw = await probe._host('host:devices-l')
            inventory(raw)  # Validate before emitting any inventory.
        return {'protocol': PROTOCOL, 'nonce': request['nonce'], 'host_id': cfg['host_id'], 'cua_version': version, 'server_version': server_version.decode('ascii'), 'inventory': raw.decode('ascii')}
    finally:
        await probe.disconnect()


def main():
    os.umask(0o077)
    if len(sys.argv) != 2 or os.environ.get('SSH_ORIGINAL_COMMAND') not in {COMMAND, PROTOCOL+' control', PROTOCOL+' cleanup'}:
        raise ValueError('Restricted host command required')
    cfg = configuration(sys.argv[1])
    # Remote stdin is not trusted to close or supply a complete line. Bound
    # bootstrap separately; the controller also bounds the entire SSH session.
    import signal
    def expired(*_):
        raise TimeoutError('Inventory deadline exceeded')
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(5)
    try:
        line = bytearray()
        while len(line) <= 4096:
            chunk = os.read(sys.stdin.fileno(), 1)
            if not chunk:
                break
            line.extend(chunk)
            if chunk == b'\n':
                break
        if not line.endswith(b'\n') or len(line) > 4096:
            raise ValueError('Bounded inventory request required')
        request = json.loads(line)
        if os.environ['SSH_ORIGINAL_COMMAND'] == COMMAND:
            result = asyncio.run(observe(cfg, request))
            sys.stdout.write(json.dumps(result, separators=(',', ':')) + '\n')
            sys.stdout.flush()
        else:
            signal.alarm(0)
            from integrations.android.remote_control import serve
            raise SystemExit(asyncio.run(serve(cfg, request, cleanup=os.environ['SSH_ORIGINAL_COMMAND'].endswith(' cleanup'))))
    finally:
        signal.alarm(0)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        # No inventory, configuration, endpoint, stderr or exception text on
        # failure. A nonzero SSH exit cannot be mistaken for an empty host.
        raise SystemExit(1)
