#!/usr/bin/env python3
"""Real native task outcome, owner takeover, permission and cleanup verification.

Set ANDROID_TASK_UI=1 to hold at takeover until work/android-task-ui-done
exists, permitting an actual console check against the printed private URL.
"""
import base64
import json
import os
import socket
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
from client import call, ROOT


def main():
    state = ROOT/'work'/('android-tasks-'+uuid.uuid4().hex[:10]); state.mkdir()
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
    endpoint = f'http://127.0.0.1:{port}'
    limited = uuid.uuid4().hex+uuid.uuid4().hex
    (state/'principals.json').write_text(json.dumps({limited: 'limited'}))
    log = (state/'service.log').open('w')
    process = subprocess.Popen([str(ROOT/'work/workflow-android-tasks'), 'serve', '--state', str(state), '--addr', f'127.0.0.1:{port}', '--go', str(ROOT/'work/tools/go/bin/go'), '--android-python', str(ROOT/'work/android/venv/bin/python'), '--android-bridge', str(ROOT/'integrations/android/bridge.py')], stdout=log, stderr=log)
    saved = {k: os.environ.get(k) for k in ['WORKFLOW_URL', 'WORKFLOW_TOKEN']}
    report = {'state_directory': str(state), 'checks': {}}
    task = None
    try:
        os.environ['WORKFLOW_URL'] = endpoint
        for _ in range(100):
            try:
                owner = (state/'owner.token').read_text().strip()
                os.environ['WORKFLOW_TOKEN'] = owner
                call('capabilities'); break
            except Exception: time.sleep(.1)
        else: raise RuntimeError('Private service unavailable')
        call('environment.put', id='device', kind='android-emulator', android_package='com.android.settings')
        call('account.put', id='native', environment_id='device', principals=['limited'], grants={'limited': ['task.complete', 'task.get']})
        expected = {'android_ui': {'package': 'com.android.settings', 'nodes': [{'text': 'Battery percentage'}, {'class': 'android.widget.Switch', 'checked': True, 'enabled': True}]}}
        task = call('task.create', account_id='native', description='Show battery percentage in the Android status bar.', expected=expected, max_actions=30)
        print('Starting Android task', flush=True)
        task = call('task.start', account_id='native', task_id=task['id'])
        run = task['run_id']; report['task_id'] = task['id']; report['run_id'] = run
        def taskcall(op, **args): return call(op, account_id='native', task_id=task['id'], **args)
        def action(tool, operator=False, **args): return taskcall('task.operator_action' if operator else 'task.action', tool=tool, arguments=args)
        def denied(op, phrase='', **args):
            try: taskcall(op, **args)
            except RuntimeError as e:
                assert phrase in str(e), str(e)
                return
            raise AssertionError('Unexpected success: '+op)
        def snap(label, operator=False):
            for _ in range(5):
                r = action('android_snapshot', operator)
                xml = ET.fromstring(call('evidence.artifact', account_id='native', event_ref=r['artifacts'][0])['text'])
                if r['result'].get('interaction_available') and any(n.get('text') == label for n in xml.iter('node')): return r, xml
                time.sleep(2)
            raise AssertionError('Expected screen unavailable: '+label)
        def tap(r, xml, label, operator=False):
            nodes = [n for n in xml.iter('node') if n.get('text') == label and n.get('workflow-ref')]
            assert len(nodes) == 1
            return action('android_tap', operator, snapshot_id=r['result']['snapshot_id'], ref=nodes[0].get('workflow-ref'))
        action('android_launch')
        r, xml = snap('Battery'); tap(r, xml, 'Battery')
        r, xml = snap('Battery percentage')
        assert [n.get('checked') for n in xml.iter('node') if n.get('class') == 'android.widget.Switch'] == ['false']
        denied('task.complete', outcome_evidence=r['evidence_ref'])
        report['checks']['wrong_native_outcome_rejected'] = True
        before = call('capture.get', account_id='native', run_id=run)
        paused = taskcall('task.takeover', reason='Verify owner control in the same native session.')
        assert paused['task']['state'] == 'paused'
        denied('task.action', 'not running', tool='android_launch', arguments={})
        try: call('capture.action', account_id='native', run_id=run, tool='android_launch', arguments={})
        except RuntimeError as e: assert 'not running' in str(e)
        else: raise AssertionError('Capture bypassed task pause')
        os.environ['WORKFLOW_TOKEN'] = limited
        denied('task.operator_action', 'not granted', tool='android_snapshot', arguments={})
        denied('task.complete', 'artifact', outcome_evidence=r['evidence_ref'])
        os.environ['WORKFLOW_TOKEN'] = owner
        report['checks']['paused_mutation_and_grant_boundaries'] = True
        if os.environ.get('ANDROID_TASK_UI') == '1':
            ready = {'url': endpoint, 'state_directory': str(state), 'task_id': task['id']}
            (ROOT/'work/android-task-ui-ready.json').write_text(json.dumps(ready))
            done = ROOT/'work/android-task-ui-done'
            done.unlink(missing_ok=True)
            print('Console ready: '+endpoint, flush=True)
            deadline = time.monotonic()+900
            while not done.exists() and time.monotonic() < deadline: time.sleep(1)
            assert done.exists(), 'Console verification timed out'
            assert taskcall('task.get')['state'] == 'running'
            report['checks']['cua_console_controls'] = True
        else:
            r, xml = snap('Battery percentage', True)
            tap(r, xml, 'Battery percentage', True)
            denied('task.complete', outcome_evidence=r['evidence_ref'])
            resumed = taskcall('task.continue')
            assert resumed['state'] == 'running' and resumed['run_id'] == run
        denied('task.action', tool='android_tap', arguments={'snapshot_id': r['result']['snapshot_id'], 'ref': 'n1'})
        r, xml = snap('Battery percentage')
        assert [n.get('checked') for n in xml.iter('node') if n.get('class') == 'android.widget.Switch'] == ['true']
        after = call('capture.get', account_id='native', run_id=run)
        assert before['process_id'] == after['process_id']
        image = call('evidence.artifact', account_id='native', event_ref=r['images'][0])
        (ROOT/'outputs/android-task-outcome.png').write_bytes(base64.b64decode(image['data']))
        completed = taskcall('task.complete', outcome_evidence=r['evidence_ref'])
        assert completed['state'] == 'completed' and completed['expected'] == expected
        capture = call('capture.get', account_id='native', run_id=run)
        assert capture['state'] == 'completed' and not capture.get('cleanup_error')
        assert subprocess.run(['/bin/ps', '-p', str(before['process_id']), '-o', 'pid='], capture_output=True).returncode != 0
        report['checks']['owner_takeover_same_process_and_fresh_resume'] = True
        report['checks']['stale_ref_rejected'] = True
        report['checks']['verified_outcome_and_owned_cleanup'] = True
        report['completed_task'] = completed
        # A second task reopens the same persistent device and is explicitly canceled.
        task = call('task.create', account_id='native', description='Verify cancellation on a persistent Android device.', expected=expected)
        task = taskcall('task.start')
        canceled = taskcall('task.cancel')
        assert canceled['state'] == 'canceled'
        record = call('capture.get', account_id='native', run_id=task['run_id'])
        assert not record.get('cleanup_error')
        report['checks']['second_boot_cancellation'] = True
        report['status'] = 'passed'
    finally:
        if (state/'owner.token').exists():
            os.environ['WORKFLOW_TOKEN'] = (state/'owner.token').read_text().strip()
            if task:
                try: call('task.cancel', account_id='native', task_id=task['id'])
                except Exception: pass
        process.terminate()
        try: process.wait(timeout=60)
        except subprocess.TimeoutExpired: process.kill(); process.wait(); report['service_forced'] = True
        log.close()
        for k, v in saved.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k] = v
        (ROOT/'outputs/android-task-checks.json').write_text(json.dumps(report, indent=2))
    print(json.dumps(report), flush=True)


if __name__ == '__main__': main()
