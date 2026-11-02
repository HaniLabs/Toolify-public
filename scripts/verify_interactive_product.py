#!/usr/bin/env python3
"""Product integration check using real Cua and ordinary saved Go on the controlled catalog."""
import argparse
import pathlib
import datetime
import json
import os
import secrets
import socket
import subprocess
import time
import uuid
from linux_verification import linux_host
from client import call, ROOT
from verify_fixture import Browser


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--binary',type=pathlib.Path,default=ROOT/'work/workflow-interactive-product')
    parser.add_argument('--spaces-config',type=pathlib.Path)
    parser.add_argument('--input-route',choices=['trusted','dom_event'])
    parser.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/interactive-product-checks.json')
    args=parser.parse_args()
    startup=[]
    runtime={}
    if args.spaces_config:
        cfg=json.loads(args.spaces_config.read_text())
        startup=['--browser-spaces-cua',cfg['CLI'],'--browser-spaces-runtime',cfg['Runtime']]
        if cfg.get('Home'): startup += ['--browser-spaces-home',cfg['Home']]
        runtime={'browser_runtime':'spaces'}
    state = ROOT/'work'/('interactive-product-'+uuid.uuid4().hex[:10])
    state.mkdir(mode=0o700)
    agent_token = secrets.token_hex(32)
    (state/'principals.json').write_text(json.dumps({agent_token: 'ui-agent'}))
    os.chmod(state/'principals.json', 0o600)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
    saved = {k: os.environ.get(k) for k in ['WORKFLOW_URL', 'WORKFLOW_TOKEN']}
    log = (state/'service.log').open('w')
    go = os.environ.get('WORKFLOW_LINUX_GO') if linux_host() else str(ROOT/'work/tools/go/bin/go')
    if not go:
        raise RuntimeError('WORKFLOW_LINUX_GO must name the configured Linux Go toolchain')
    process = subprocess.Popen([str(args.binary), 'serve', '--state', str(state), '--addr', f'127.0.0.1:{port}', '--go', go, '--cua', str(ROOT/'work/venv/bin/cua-driver')]+startup, stdout=log, stderr=log)
    browser = None
    report = {'state_directory': str(state), 'scope': 'controlled read-only Cua browser workflow product integration'}
    try:
        os.environ['WORKFLOW_URL'] = f'http://127.0.0.1:{port}'
        for _ in range(100):
            try:
                os.environ['WORKFLOW_TOKEN'] = (state/'owner.token').read_text().strip()
                call('capabilities'); break
            except Exception: time.sleep(.1)
        else: raise RuntimeError('Private service unavailable')
        owner_token = os.environ['WORKFLOW_TOKEN']
        def agent(operation, **args):
            os.environ['WORKFLOW_TOKEN'] = agent_token
            try: return call(operation, **args)
            finally: os.environ['WORKFLOW_TOKEN'] = owner_token
        def refused(fn, fragment):
            try: fn()
            except RuntimeError as error:
                assert fragment in str(error), str(error)
                return True
            raise AssertionError('Expected refusal: '+fragment)
        def wait_job(job):
            deadline = time.monotonic()+90
            while time.monotonic() < deadline:
                job = call('job.get', account_id='ui', job_id=job['id'])
                if job['state'] not in ['queued', 'running']: return job
                time.sleep(.2)
            raise RuntimeError('Job did not settle')
        operations = ['browser.navigate', 'browser.snapshot', 'browser.type', 'browser.click']
        policy = dict(read_only_assurance=True, read_page=True, pages={'catalog': 'http://127.0.0.1:7320/'}, controls={'query': dict(page='catalog', role='textbox', name='Search products', action='type'), 'search': dict(page='catalog', role='button', name='Search', action='click')}, max_calls=32, max_text_bytes=200)
        if args.input_route: policy['controls']['search']['input_route']=args.input_route
        call('environment.put', **runtime, id='env', kind='browser', origins=['http://127.0.0.1:7320'], interactive_policy=policy)
        grants = {'ui-agent': ['workflow.create', 'workflow.build', 'workflow.get', 'workflow.validate', 'workflow.run', 'job.get', 'schedule.create', 'schedule.get', 'evidence.artifact']}
        call('account.put', id='ui', environment_id='env', principals=['ui-agent'], grants=grants)
        print('Discovering catalog controls through Cua', flush=True)
        browser = Browser('ui',input_route=args.input_route); browser.navigate(); discovery = browser.search('blue'); browser.stop(); browser = None
        # A bounded test-only pause makes the concurrency check reproducible.
        source = (ROOT/'examples/interactivecatalog/workflow.go').read_text().replace('func main() {', 'func main() {\n time.Sleep(2 * time.Second)')
        spec = dict(account_id='ui', name='catalog', mode='interactive', transport='cua', operations=operations, read_only=True, timeout_seconds=35, allowed_origins=[], evidence=[discovery['outcome_evidence']], source=source)
        report['missing_grant_rejected'] = refused(lambda: agent('workflow.create', **spec), 'not granted')
        call('account.access', account_id='ui', principals=['ui-agent'], grants=grants, interactive_operations={'ui-agent': operations})
        report['foreign_policy_binding_rejected'] = refused(lambda: agent('workflow.create', **dict(spec, interactive_policy_sha256='wrong')), 'policy')
        version = agent('workflow.create', **spec)
        assert len(version['spec']['interactive_policy_sha256']) == 64
        version = agent('workflow.build', account_id='ui', version_id=version['id'])
        report['unvalidated_run_rejected'] = refused(lambda: agent('workflow.run', account_id='ui', version_id=version['id'], input={'query': 'green'}), 'built and validated')
        print('Validating changed inputs against protected fresh Cua observations', flush=True)
        browser = Browser('ui',input_route=args.input_route); browser.navigate()
        cases = [{k: v for k, v in browser.search(q).items() if k != 'click_action'} for q in ['green', 'absent']]
        report['forged_outcome_rejected'] = refused(lambda: agent('workflow.validate', account_id='ui', version_id=version['id'], cases=[dict(c, expected={'forged': True}) for c in cases]), 'protected visible JSON')
        version = agent('workflow.validate', account_id='ui', version_id=version['id'], cases=cases)
        assert version['validated'] and all(c['match'] and len(c['interactive_evidence']) >= 7 for c in version['validation'])
        report.update(version_id=version['id'], policy_sha256=version['spec']['interactive_policy_sha256'], discovery=discovery, validation=version['validation'], validation_run=browser.run)
        browser.stop(); browser = None
        print('Running saved Go with owned browser and rejecting concurrent capture actions', flush=True)
        job = agent('workflow.run', account_id='ui', version_id=version['id'], input={'query': 'notebook'})
        deadline = time.monotonic()+30
        while time.monotonic() < deadline:
            current = call('job.get', account_id='ui', job_id=job['id'])
            if current.get('capture_run_id'):
                record = call('capture.get', account_id='ui', run_id=current['capture_run_id'])
                if record['state'] == 'running': break
            time.sleep(.05)
        else: raise AssertionError('Job browser did not become active')
        report['concurrent_action_rejected'] = refused(lambda: call('capture.action', account_id='ui', run_id=current['capture_run_id'], tool='get_browser_state', arguments={}), 'reserved')
        job = wait_job(job)
        assert job['state'] == 'completed' and job['result']['output']['total_stock'] == 11, job
        capture = call('capture.get', account_id='ui', run_id=job['capture_run_id'])
        assert capture['state'] == 'completed' and not capture.get('cleanup_error'), capture
        report.update(routine_job=job, routine_capture=capture)
        print('Checking scheduled dispatch and revocation during browser startup', flush=True)
        next_time = (datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=2)).isoformat()
        schedule = agent('schedule.create', account_id='ui', version_id=version['id'], input={'query': 'red'}, next=next_time, interval_seconds=60)
        deadline = time.monotonic()+30
        while time.monotonic() < deadline:
            schedule = agent('schedule.get', account_id='ui', schedule_id=schedule['id'])
            if schedule.get('last_job'):
                scheduled = call('job.get', account_id='ui', job_id=schedule['last_job'])
                if scheduled.get('capture_run_id'): break
            time.sleep(.1)
        else: raise AssertionError('Scheduled browser did not start')
        call('account.revoke', account_id='ui', principal='ui-agent')
        scheduled = call('job.get', account_id='ui', job_id=scheduled['id'])
        schedule = call('schedule.get', account_id='ui', schedule_id=schedule['id'])
        stopped = call('capture.get', account_id='ui', run_id=scheduled['capture_run_id'])
        assert scheduled['state'] == 'canceled' and not schedule['enabled'], scheduled
        assert stopped['state'] in ['failed', 'interrupted', 'completed'] and not stopped.get('cleanup_error'), stopped
        report['revoked_schedule'] = dict(job=scheduled, schedule=schedule, capture=stopped)
        report['revoked_principal_rejected'] = refused(lambda: agent('workflow.run', account_id='ui', version_id=version['id'], input={'query': 'blue'}), 'access')
        report['status'] = 'passed'
    finally:
        if browser:
            try: browser.stop()
            except Exception: pass
        process.terminate()
        try: process.wait(timeout=45)
        except subprocess.TimeoutExpired: process.kill(); process.wait(); report['forced_shutdown'] = True
        log.close()
        for k, v in saved.items():
            if v is None: os.environ.pop(k, None)
            else: os.environ[k] = v
        args.output.write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps({'status': report['status'], 'report': str(args.output)}))

if __name__ == '__main__': main()
