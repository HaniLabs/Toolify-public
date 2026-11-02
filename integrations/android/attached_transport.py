"""Existing-device transport beneath pinned Cua Mobile/ADBTransport.

No adb subprocess or runtime ownership. The coordinator must supply a device
lease and expose only its fixed Device operations, never this internal shell API.
"""
import asyncio
from contextlib import asynccontextmanager
import importlib.metadata
import ipaddress
import re
import struct
import subprocess
from cua_sandbox.transport.adb import ADBTransport

BOOT = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}')
MAX_OUTPUT = 2 << 20
MAX_PACKETS = 4096


def endpoint(address):
    host, separator, port = address.rpartition(':')
    if host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    try:
        ip = ipaddress.ip_address(host)
        valid = separator and ip.is_loopback and '%' not in host and port.isascii() and port.isdecimal() and 1 <= int(port) <= 65535 and str(int(port)) == port
    except ValueError:
        valid = False
    if not valid:
        raise ValueError('Existing ADB server requires literal loopback host:port')
    return host, int(port)


def inventory(payload):
    if len(payload) > 65535 or any(c > 126 or c < 32 and c not in (9, 10) for c in payload):
        raise RuntimeError('Invalid ADB inventory bytes')
    result = []
    serials, ids = set(), set()
    for line in payload.decode('ascii').splitlines():
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2 or len(parts[0]) > 256 or parts[0] in serials or len(result) >= 128:
            raise RuntimeError('Ambiguous or oversized ADB inventory')
        serials.add(parts[0])
        row = {'serial': parts[0], 'state': parts[1]}
        if parts[1:3] == ['no', 'permissions']:
            row['state'] = 'no permissions'
            result.append(row)
            continue
        for part in parts[2:]:
            key, sep, value = part.partition(':')
            if not sep or not value or key in row:
                raise RuntimeError('Invalid ADB descriptor')
            row[key] = value
        value = row.get('transport_id')
        if value is not None:
            if not value.isdecimal() or not 0 < int(value) < 2**64 or str(int(value)) != value or value in ids:
                raise RuntimeError('Ambiguous ADB transport ID')
            ids.add(value)
        result.append(row)
    return result


class AttachedTransport(ADBTransport):
    """Cua transport with exact host transport and per-command boot guards.

    require_usb=False is internal emulator validation only. No product API may
    silently select it as a fallback for an absent physical device.
    """
    def __init__(self, address, serial, transport_id, *, require_usb=True):
        super().__init__(serial=serial)
        self.address = endpoint(address)
        if not isinstance(serial, str) or not 0 < len(serial) <= 256 or any(ord(c) < 33 or ord(c) > 126 for c in serial):
            raise ValueError('Invalid selected device serial')
        if type(transport_id) is not int or not 0 < transport_id < 2**64:
            raise ValueError('Invalid selected transport ID')
        self.transport_id = transport_id
        self.require_usb = require_usb
        self.boot_id = ''
        self.usb = ''
        self._connected = False
        self._closed = False
        self._writers = set()
        self._operation = asyncio.Lock()

    @asynccontextmanager
    async def _connection(self):
        if self._closed:
            raise RuntimeError('Attached transport is closed')
        reader, writer = await asyncio.open_connection(*self.address, limit=65536)
        self._writers.add(writer)
        try:
            if self._closed:
                raise RuntimeError('Attached transport is closed')
            yield reader, writer
        finally:
            self._writers.discard(writer)
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1)
            except (OSError, asyncio.TimeoutError):
                pass

    async def _request(self, reader, writer, command):
        data = command.encode('utf-8')
        if not 0 < len(data) <= 16384:
            raise RuntimeError('ADB request exceeds limit')
        writer.write(f'{len(data):04x}'.encode('ascii') + data)
        await writer.drain()
        status = await reader.readexactly(4)
        if status != b'OKAY':
            # Neither FAIL bodies nor malformed wire text are exposed in errors.
            raise RuntimeError('ADB request refused or protocol unavailable')

    async def _host(self, command):
        if command not in ('host:version', 'host:devices-l'):
            raise RuntimeError('Unsupported host service')
        async with self._connection() as (reader, writer):
            await self._request(reader, writer, command)
            size = await reader.readexactly(4)
            if not re.fullmatch(b'[0-9a-fA-F]{4}', size):
                raise RuntimeError('Invalid ADB host response length')
            return await reader.readexactly(int(size, 16))

    async def _identity(self):
        rows = inventory(await self._host('host:devices-l'))
        matches = [r for r in rows if r['serial'] == self._serial and r.get('transport_id') == str(self.transport_id)]
        if len(matches) != 1 or matches[0]['state'] != 'device':
            raise RuntimeError('Selected device transport absent or unauthorized')
        row = matches[0]
        if self.require_usb and (not row.get('usb') or self._serial.startswith('emulator-') or ':' in self._serial or '._adb-tls-' in self._serial):
            raise RuntimeError('Selected transport is not a reported USB device')
        if self._connected and row.get('usb', '') != self.usb:
            raise RuntimeError('Selected USB path changed; new attachment required')
        return row

    async def _shell(self, command, *, initial=False):
        if initial:
            if command != 'cat /proc/sys/kernel/random/boot_id':
                raise RuntimeError('Only initial boot identity may be read unguarded')
        else:
            if not self.boot_id or not BOOT.fullmatch(self.boot_id):
                raise RuntimeError('Device boot identity unavailable')
            command = f'if [ "$(cat /proc/sys/kernel/random/boot_id)" != "{self.boot_id}" ]; then exit 125; fi; ' + command
        async with self._connection() as (reader, writer):
            await self._request(reader, writer, f'host:transport-id:{self.transport_id}')
            await self._request(reader, writer, 'shell,v2,raw:' + command)
            # No interactive stdin; keep the socket open for stdout/stderr/exit.
            writer.write(struct.pack('<BI', 4, 0))
            await writer.drain()
            stdout, stderr = bytearray(), bytearray()
            for _ in range(MAX_PACKETS):
                kind, size = struct.unpack('<BI', await reader.readexactly(5))
                if kind not in (1, 2, 3) or size > MAX_OUTPUT or len(stdout) + len(stderr) + size > MAX_OUTPUT:
                    raise RuntimeError('Invalid or oversized Android shell response')
                if kind == 3 and size != 1:
                    raise RuntimeError('Invalid Android exit status')
                data = await reader.readexactly(size)
                if kind == 3:
                    if data[0] == 125:
                        raise RuntimeError('Device boot guard failed; new attachment required')
                    return subprocess.CompletedProcess(['bound-adb-shell'], data[0], bytes(stdout), bytes(stderr))
                (stdout if kind == 1 else stderr).extend(data)
            raise RuntimeError('Android shell packet limit exceeded')

    async def connect(self):
        async with self._operation:
            if self._connected or self._closed:
                raise RuntimeError('Attachment cannot be reopened')
            if importlib.metadata.version('cua-sandbox') != '0.9.1':
                raise RuntimeError('Unsupported Cua Android version')
            try:
                async with asyncio.timeout(15):
                    if await self._host('host:version') != b'0029':
                        raise RuntimeError('Unvalidated ADB protocol version')
                    row = await self._identity()
                    result = await self._shell('cat /proc/sys/kernel/random/boot_id', initial=True)
                    boot = result.stdout.decode('ascii').strip()
                    if result.returncode != 0 or not BOOT.fullmatch(boot):
                        raise RuntimeError('Invalid device boot identity')
                    self.boot_id, self.usb = boot, row.get('usb', '')
                    self._connected = True
                    self._adb = "bound-socket-only"  # Cua screenshot readiness sentinel; never executed.
                    ready = await self._shell('getprop sys.boot_completed')
                    if ready.returncode != 0 or ready.stdout.strip() != b'1':
                        raise RuntimeError('Device boot not complete')
            except BaseException:
                await self.disconnect()
                raise

    def _adb_cmd(self, *args, **kwargs):
        raise RuntimeError('Synchronous adb, root and forwarding are unavailable')

    async def _adb_cmd_async(self, *args, timeout=15):
        if not args or args[0] not in ('shell', 'exec-out') or not all(isinstance(a, str) for a in args):
            raise RuntimeError('Only bound shell observations and Cua controls are supported')
        if args[0] == 'exec-out' and args[1:] != ('screencap', '-p'):
            raise RuntimeError('Only Cua PNG screenshot exec-out is supported')
        command = ' '.join(args[1:])
        if not command or len(command.encode()) > 8192 or '\x00' in command:
            raise RuntimeError('Invalid bound command')
        async with self._operation:
            if not self._connected or self._closed:
                raise RuntimeError('Attached transport unavailable')
            try:
                async with asyncio.timeout(min(timeout, 30)):
                    await self._identity()
                    result = await self._shell(command)
            except BaseException:
                # An uncertain call permanently fences this attachment. There is
                # no automatic action replay, reconnect, server start or root.
                await self.disconnect()
                raise
            if result.returncode != 0:
                # A framed nonzero exit is an observed command failure, not a
                # lost transport. Device may retry fresh UI reads; it never
                # retries mutations and consumes their snapshot refs first.
                raise RuntimeError('Device command reported failure; fresh observation required')
            return result

    async def send(self, action, **params):
        if action != 'shell' or set(params) != {'command'} or not isinstance(params['command'], str):
            raise ValueError('Only fixed coordinator shell operations are supported')
        result = await self._adb_cmd_async('shell', params['command'])
        return {'stdout': result.stdout.decode(errors='replace'), 'stderr': result.stderr.decode(errors='replace'), 'returncode': result.returncode}

    async def disconnect(self):
        self._closed = True
        self._connected = False
        for writer in list(self._writers):
            writer.close()
        # Connection context managers await socket closure. No server/device
        # process is stopped, and no claim is made about a cancelled action's outcome.
