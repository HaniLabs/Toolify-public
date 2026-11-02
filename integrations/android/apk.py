"""Pinned SDK APK inspection and owned-emulator provisioning.

No download, upgrade, uninstall, data clear, permission grant or USB entry point.
"""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from integrations.android.local import WORK, JAVA

DIGEST = re.compile(r'[0-9a-f]{64}')
PACKAGE = re.compile(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+')
MAX_APK = 256 << 20


def file_digest(path):
    if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= MAX_APK:
        raise ValueError('A regular bounded APK is required')
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def inspect(path):
    build = WORK/'sdk/build-tools/34.0.0'
    env = dict(os.environ, JAVA_HOME=str(JAVA))
    def run(*command):
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, timeout=30)
        if result.returncode or len(result.stdout) > 1 << 20:
            raise ValueError('APK inspection failed')
        return result.stdout.decode('utf-8', errors='strict')
    digest = file_digest(path)
    badging = run(str(build/'aapt2'), 'dump', 'badging', str(path))
    rows = re.findall(r"^package: name='([^']+)' versionCode='([0-9]*)'[^\n]*$", badging, re.M)
    if len(rows) != 1 or not PACKAGE.fullmatch(rows[0][0]) or re.search(r"\bsplit='[^']+'", badging):
        raise ValueError('A single base APK with a valid package is required')
    certs = run(str(build/'apksigner'), 'verify', '--print-certs', str(path))
    signers = re.findall(r'^Signer #[0-9]+ certificate SHA-256 digest: ([0-9a-f]{64})$', certs, re.M)
    if not signers or len(signers) > 16 or file_digest(path) != digest:
        raise ValueError('APK signer or stable bytes unavailable')
    return {'sha256': digest, 'package': rows[0][0], 'version_code': rows[0][1] or '0',
            'signer_sha256': sorted(set(signers)), 'size_bytes': path.stat().st_size,
            'inspection': 'Android SDK build-tools 34.0.0 aapt2/apksigner'}


class AppGuard:
    def __init__(self, transport, package, digest):
        if not PACKAGE.fullmatch(package) or not DIGEST.fullmatch(digest):
            raise ValueError('Invalid APK binding')
        self.transport, self.package, self.digest = transport, package, digest

    async def shell(self, *args, absent=False):
        # The pinned SDK has no checked install/identity operation. Its exact
        # bound ADB executor supplies this fixed gap adapter; no public shell.
        result = await self.transport._adb_cmd_async('shell', *args, timeout=20)
        if len(result.stdout) > 8192 or (result.returncode and not (absent and result.returncode == 1 and not result.stdout and not result.stderr)):
            raise ValueError('Installed APK observation unavailable')
        return result.stdout.decode('utf-8', errors='strict').strip()

    async def installed(self):
        if await self.shell('am', 'get-current-user') != '0':
            raise ValueError('Owned APK binding requires Android user 0')
        raw = await self.shell('pm', 'path', '--user', '0', self.package, absent=True)
        if not raw:
            return None
        # No split packages or arbitrary shell paths. Installed code must be
        # one Package Manager base APK in the owned emulator data partition.
        match = re.fullmatch(r'package:(/data/app/[A-Za-z0-9_+/=.~:-]+/base\.apk)', raw)
        if not match:
            raise ValueError('Single installed base APK unavailable')
        path = match[1]
        value = await self.shell('sha256sum', path)
        if not re.fullmatch(re.escape(self.digest)+r'\s+'+re.escape(path), value):
            raise ValueError('Installed APK differs from the immutable environment')
        return self.digest

    async def check(self):
        if await self.installed() != self.digest:
            raise ValueError('Configured APK is no longer installed')

    async def provision(self, path, state):
        if file_digest(path) != self.digest:
            raise ValueError('Stored APK digest changed')
        marker = state/'apk-provision.json'
        if marker.exists():
            if marker.is_symlink() or marker.stat().st_size > 8192:
                raise ValueError('Provisioning marker unavailable')
            prior = json.loads(marker.read_text())
            if prior.get('sha256') != self.digest or prior.get('state') not in ('dispatch-pending', 'observed-installed'):
                raise ValueError('Provisioning marker does not match the environment')
        observed = await self.installed()
        if observed:
            outcome = 'retained'
        else:
            if marker.exists():
                raise ValueError('Prior APK provisioning is unresolved or installed app disappeared; no automatic retry')
            # Durable intent precedes dispatch. An interrupted install is only
            # reconciled by observing the exact installed digest on a later boot.
            with marker.open('x') as stream:
                json.dump({'sha256': self.digest, 'state': 'dispatch-pending'}, stream)
                stream.flush(); os.fsync(stream.fileno())
            fd = os.open(state, os.O_RDONLY)
            try: os.fsync(fd)
            finally: os.close(fd)
            result = await self.transport._adb_cmd_async('install', '--no-streaming', str(path), timeout=120)
            if result.returncode or result.stdout.strip().splitlines()[-1:] != [b'Success']:
                raise ValueError('APK installation unverified; inspect provisioning state before replacement')
            await self.check()
            outcome = 'installed'
        # Commit the observed installation, retaining a fence if it disappears.
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode='w', dir=state, prefix='.apk-provision-', delete=False) as stream:
                temporary = Path(stream.name)
                json.dump({'sha256': self.digest, 'state': 'observed-installed'}, stream)
                stream.flush(); os.fsync(stream.fileno())
            os.replace(temporary, marker)
            fd = os.open(state, os.O_RDONLY)
            try: os.fsync(fd)
            finally: os.close(fd)
        finally:
            if temporary: temporary.unlink(missing_ok=True)
        return {'apk_sha256': self.digest, 'provisioning': outcome, 'android_user': 0}


if __name__ == '__main__':
    try:
        if len(sys.argv) != 2:
            raise ValueError('Expected an APK snapshot')
        print(json.dumps(inspect(Path(sys.argv[1]))))
    except Exception:
        print('APK inspection unavailable', file=sys.stderr)
        raise SystemExit(1)
