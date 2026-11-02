#!/usr/bin/env python3
"""Crash only a private test service; prove refusal and recovery without replay."""
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import time
import uuid
from client import call, ROOT


def main():
    state = ROOT/'work'/('android-recovery-'+uuid.uuid4().hex[:10]); state.mkdir()
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
    endpoint = f'http://127.0.0.1:{port}'
    reader = uuid.uuid4().hex+uuid.uuid4().hex
    (state/'principals.json').write_text(json.dumps({reader:'reader'}))
    log = (state/'service.log').open('w')
    argv = [str(ROOT/'work/workflow-android-recovery'), 'serve', '--state', str(state), '--addr', f'127.0.0.1:{port}', '--go', str(ROOT/'work/tools/go/bin/go'), '--android-python', str(ROOT/'work/android/venv/bin/python'), '--android-bridge', str(ROOT/'integrations/android/bridge.py')]
    saved = {k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']}
    process = None; frozen = None; active = None; owned_children = []; identities = {}
    def identity(pid):
        return subprocess.run(['/bin/ps','-ww','-p',str(pid),'-o','lstart=,command='],capture_output=True,text=True).stdout.strip()
    def terminate_owned(pid):
        if identities.get(pid) and identity(pid)==identities[pid]:
            try: os.kill(pid,signal.SIGTERM)
            except ProcessLookupError: pass
    report = {'state_directory':str(state), 'checks':{}}
    try:
        os.environ['WORKFLOW_URL'] = endpoint
        def start():
            nonlocal process
            process = subprocess.Popen(argv, stdout=log, stderr=log)
            for _ in range(100):
                try:
                    os.environ['WORKFLOW_TOKEN'] = (state/'owner.token').read_text().strip()
                    call('capabilities'); return
                except Exception: time.sleep(.1)
            raise RuntimeError('Private service unavailable')
        def denied(op, phrase='', **args):
            try: call(op, account_id='native', **args)
            except RuntimeError as e:
                assert phrase in str(e), str(e)
                return
            raise AssertionError('Unexpected success: '+op)
        start(); owner = os.environ['WORKFLOW_TOKEN']
        call('environment.put', id='device', kind='android-emulator', android_package='com.android.settings')
        call('account.put', id='native', environment_id='device', principals=['reader'])
        task = call('task.create', account_id='native', description='Remain active for owned crash recovery verification.', expected={'android_ui':{'package':'com.android.settings','nodes':[{'text':'Battery'}]}})
        print('Booting owned crash-test emulator', flush=True)
        task = call('task.start', account_id='native', task_id=task['id']); active = task['run_id']
        binding = call('capture.get', account_id='native', run_id=active)
        denied('capture.verify_cleanup', run_id=active)
        # Find only this service's exact configured bridge child and its two
        # runtime children before the intentional crash.
        rows = subprocess.check_output(['/bin/ps','-ww','-axo','pid=,ppid=,command='],text=True).splitlines()
        matches = []
        for line in rows:
            parts = line.strip().split(None,2)
            if len(parts)==3 and parts[1]==str(process.pid) and str(ROOT/'integrations/android/bridge.py') in parts[2] and str(state/'android/device') in parts[2]: matches.append(int(parts[0]))
        assert len(matches)==1, 'Exact owned bridge unavailable'
        frozen = matches[0]
        owned_children = []
        for line in rows:
            parts = line.strip().split(None,2)
            if len(parts)==3 and parts[1]==str(frozen) and str(ROOT/'work/android/sdk') in parts[2]: owned_children.append(int(parts[0]))
        assert binding['process_id'] in owned_children and len(owned_children)==2, 'Exact emulator and private ADB children unavailable'
        owned_children.sort(key=lambda pid: pid != binding['process_id'])
        identities = {pid:identity(pid) for pid in owned_children}
        os.kill(frozen, signal.SIGKILL); frozen = None
        process.kill(); process.wait(timeout=10)
        start()
        interrupted = call('capture.get', account_id='native', run_id=active)
        assert interrupted['state']=='interrupted' and interrupted['cleanup_error']
        denied('capture.start')
        denied('capture.verify_cleanup', run_id=active)
        report['checks']['crash_fence_and_live_host_refusal'] = True
        assert subprocess.run(['/bin/ps','-p',str(binding['process_id']),'-o','pid='],capture_output=True).returncode==0
        report['checks']['orphan_runtime_refused_without_termination'] = True
        # Explicit test teardown of the two children whose ownership was checked
        # before the crash. This is not a product recovery action.
        emulator = binding['process_id']
        owned_children.sort(key=lambda pid: pid != emulator)
        terminate_owned(emulator)
        for _ in range(180):
            if not identity(emulator): break
            time.sleep(.5)
        else: raise AssertionError('Owned emulator did not settle before ADB teardown')
        for pid in owned_children:
            if pid != emulator: terminate_owned(pid)
        for _ in range(180):
            if all(subprocess.run(['/bin/ps','-p',str(pid),'-o','pid='],capture_output=True).returncode != 0 for pid in owned_children): break
            time.sleep(.5)
        else: raise AssertionError('Owned emulator did not exit after explicit test teardown')
        owned_children = []
        # Let bridge finalization release the host lock, then exercise occupied
        # ports independently of the runtime process check.
        import fcntl
        with (ROOT/'work/android/verification.lock').open('a') as lock:
            for _ in range(100):
                try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB); break
                except BlockingIOError: time.sleep(.1)
            else: raise AssertionError('Host lock did not settle')
            fcntl.flock(lock,fcntl.LOCK_UN)
        with socket.socket() as occupied:
            occupied.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            occupied.bind(('127.0.0.1',5039)); occupied.listen()
            denied('capture.verify_cleanup', run_id=active)
        os.environ['WORKFLOW_TOKEN'] = reader
        denied('capture.verify_cleanup', 'owner required', run_id=active)
        os.environ['WORKFLOW_TOKEN'] = owner
        proof = call('capture.verify_cleanup', account_id='native', run_id=active)
        assert proof['cleanup_error']==interrupted['cleanup_error'] and proof['state']=='interrupted'
        assert proof['cleanup_verification']['method']=='local-android-host-quiescence-v1'
        old_task = call('task.get', account_id='native', task_id=task['id'])
        assert old_task['state']=='interrupted'
        report['checks']['port_and_non_owner_refusal'] = True
        report['checks']['proof_preserves_error_and_no_task_replay'] = True
        report['recovered_capture'] = proof
        active = None
        process.terminate(); process.wait(timeout=60); start()
        again = call('capture.get', account_id='native', run_id=proof['run_id'])
        assert again['cleanup_verification']==proof['cleanup_verification']
        assert call('task.get', account_id='native', task_id=task['id'])['state']=='interrupted'
        print('Reopening verified environment after restart', flush=True)
        fresh = call('capture.start', account_id='native'); active = fresh['run_id']
        assert active != proof['run_id']
        call('capture.action', account_id='native', run_id=active, tool='android_launch', arguments={})
        snap = call('capture.action', account_id='native', run_id=active, tool='android_snapshot', arguments={})
        assert snap['result']['interaction_available']
        call('capture.stop', account_id='native', run_id=active)
        record = call('capture.get', account_id='native', run_id=active)
        assert record['state']=='completed' and not record.get('cleanup_error')
        report['checks']['restart_preserved_proof_and_fresh_capture'] = True
        report['fresh_run_id'] = active; active = None
        report['status'] = 'passed'
    finally:
        for pid in owned_children:
            terminate_owned(pid)
            for _ in range(100):
                if not identity(pid): break
                time.sleep(.1)
        if process and process.poll() is None:
            if active:
                try: call('capture.stop', account_id='native', run_id=active)
                except Exception: pass
            process.terminate()
            try: process.wait(timeout=60)
            except subprocess.TimeoutExpired: process.kill(); process.wait(); report['forced_shutdown'] = True
        log.close()
        for k,v in saved.items():
            if v is None: os.environ.pop(k,None)
            else: os.environ[k]=v
        (ROOT/'outputs/android-recovery-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report),flush=True)


if __name__=='__main__': main()
