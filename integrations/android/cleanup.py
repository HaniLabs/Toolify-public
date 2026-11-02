"""Read-only cleanup proof for the pinned local Android adapter.

Caller must hold verification.lock until the coordinator commits the receipt.
No device command, process signal, file deletion or AVD repair is performed.
"""
import os
from pathlib import Path
import platform
import subprocess
from integrations.android.local import WORK

METHOD = 'local-android-host-quiescence-v1'


def check_processes(output, state, own_pid):
    if len(output) > 4 * 1024 * 1024:
        raise RuntimeError('Process inventory exceeded verification limit')
    markers = [str(WORK/'sdk')+'/', str(WORK/'runtime-sdk')+'/',
               str(state), str(WORK.parent.parent/'integrations/android/log_stream.py')]
    for line in output.splitlines():
        fields = line.strip().split(None, 1)
        if len(fields) != 2 or not fields[0].isdigit():
            raise RuntimeError('Process inventory could not be verified')
        if int(fields[0]) == own_pid:
            continue
        if any(marker in fields[1] for marker in markers):
            raise RuntimeError('Android runtime or environment process is still present (pid '+fields[0]+')')


def verify(state):
    if platform.system() != 'Darwin' or platform.machine() != 'arm64':
        raise RuntimeError('Cleanup verification requires the measured macOS arm64 host')
    state = Path(state).resolve()
    processes = subprocess.run(['/bin/ps', '-ww', '-axo', 'pid=,command='],
                               capture_output=True, text=True, timeout=5, check=True)
    check_processes(processes.stdout, state, os.getpid())
    ports = subprocess.run(['/usr/sbin/lsof', '-nP', '-iTCP:5039,5554,5555,8554',
                            '-sTCP:LISTEN', '-Fp'], capture_output=True, text=True, timeout=5)
    if ports.returncode != 1 or ports.stdout or ports.stderr:
        raise RuntimeError('Private Android runtime ports are occupied or could not be verified')
    return {'method': METHOD, 'state_directory': str(state), 'host_lock_held': True,
            'runtime_processes_absent': True, 'private_ports_clear': True,
            'limitations': ['local pinned adapter only', 'no claim of AVD data integrity or complete trailing evidence']}
