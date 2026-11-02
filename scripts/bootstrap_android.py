#!/usr/bin/env python3
"""Install workspace-local Android dependencies. SDK licenses are accepted by Cua."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from integrations.android.local import WORK, JAVA, configure, make_overlay

URL = 'https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.12.1%2B1/OpenJDK21U-jdk_aarch64_mac_hotspot_21.0.12.1_1.tar.gz'
SHA = '3623232f33a9c3baadf304480b2535f9a3cba8a58d42ecbb438ba267315d9998'


def main():
    configure(overlay=False)
    archive = WORK / 'downloads' / URL.rsplit('/', 1)[1]
    archive.parent.mkdir(exist_ok=True)
    if not archive.exists():
        urllib.request.urlretrieve(URL, archive)
    if hashlib.file_digest(archive.open('rb'), 'sha256').hexdigest() != SHA:
        raise RuntimeError('Java archive integrity mismatch')
    if not JAVA.exists():
        (WORK / 'java').mkdir(exist_ok=True)
        with tarfile.open(archive) as source:
            source.extractall(WORK / 'java', filter='data')
    python = WORK / 'venv/bin/python'
    if not python.exists():
        subprocess.run([sys.executable, '-m', 'venv', str(WORK / 'venv')], check=True)
    subprocess.run([str(python), '-m', 'pip', 'install', '--extra-index-url',
                    'https://wheels.cua.ai/simple', '-r',
                    str(ROOT / 'integrations/android/requirements.lock')], check=True)
    subprocess.run([str(python), '-c', 'from cua_sandbox.runtime.android_emulator import _ensure_sdk; _ensure_sdk()'], check=True)
    # The pinned Cua installer skips package repair if adb and emulator exist.
    required = ['platforms/android-34/android.jar',
                'system-images/android-34/google_apis/arm64-v8a/system.img']
    if not all((WORK / 'sdk' / path).exists() for path in required):
        raise RuntimeError('Incomplete SDK; repair required Android 34 packages with the scoped sdkmanager')
    # Use the SDK virtualenv in the launcher's shebang, even when bootstrap is run outside it.
    subprocess.run([str(python), '-c', 'from integrations.android.local import make_overlay; make_overlay()'], cwd=ROOT, check=True)
    revisions = {str(p.relative_to(WORK / 'sdk')): p.read_text()
                 for p in (WORK / 'sdk').rglob('source.properties')}
    (WORK / 'installed.json').write_text(json.dumps({'java_sha256': SHA, 'cua_sandbox': '0.9.1',
        'sdk_revisions': revisions, 'sdk_revision_pin': False}, indent=2))
    print('Android dependencies ready. SDK package revisions are recorded, not immutable pins.')

if __name__ == '__main__':
    main()
