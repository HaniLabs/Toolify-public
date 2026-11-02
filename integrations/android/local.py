"""Scoped Cua SDK setup for the measured macOS arm64 Android adapter."""
import os
from pathlib import Path
import platform
import sys
import subprocess

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / 'work/android'
JAVA = WORK / 'java/jdk-21.0.12.1+1/Contents/Home'


def configure(*, overlay=True, adb_port=5039):
    if platform.system() != 'Darwin' or platform.machine() != 'arm64':
        raise RuntimeError('Only macOS arm64 has been validated for this adapter')
    os.umask(0o077)
    for key, child in {
        'CUA_HOME': 'cua-home',
        'ANDROID_HOME': 'runtime-sdk' if overlay else 'sdk',
        'ANDROID_SDK_ROOT': 'runtime-sdk' if overlay else 'sdk',
        'ANDROID_USER_HOME': 'user', 'ANDROID_EMULATOR_HOME': 'user',
        'ANDROID_AVD_HOME': 'cua-home/android-avd',
    }.items():
        path = WORK / child
        path.mkdir(parents=True, exist_ok=True)
        os.environ[key] = str(path)
    os.environ.update(JAVA_HOME=str(JAVA), ADB_SERVER_SOCKET=f'tcp:{adb_port}',
                      ANDROID_ADB_SERVER_PORT=str(adb_port),
                      CUA_TELEMETRY_ENABLED='false', ADB_MDNS_AUTO_CONNECT='')


def make_overlay():
    """Keep the SDK unchanged; replace only the emulator entry point."""
    overlay = WORK / 'runtime-sdk'
    overlay.mkdir(exist_ok=True)
    for child in (WORK / 'sdk').iterdir():
        if child.name == 'emulator':
            continue
        target = overlay / child.name
        if not target.exists():
            target.symlink_to(child, target_is_directory=child.is_dir())
    launcher = overlay / 'emulator/emulator'
    launcher.parent.mkdir(exist_ok=True)
    launcher.write_text(f'#!{sys.executable}\nimport runpy\nrunpy.run_path({str(ROOT / "integrations/android/emulator_launch.py")!r}, run_name="__main__")\n')
    launcher.chmod(0o700)


def listeners(pid):
    result = subprocess.run(['lsof', '-nP', '-a', '-p', str(pid), '-iTCP', '-sTCP:LISTEN', '-Fn'],
                            capture_output=True, text=True, timeout=5)
    if result.returncode not in (0, 1):
        raise RuntimeError('Cannot inspect owned process listeners')
    addresses = [line[1:] for line in result.stdout.splitlines() if line.startswith('n')]
    if not addresses or any(not (a.startswith('127.0.0.1:') or a.startswith('[::1]:')) for a in addresses):
        raise RuntimeError(f'Unexpected owned process listeners: {addresses}')
    return addresses
