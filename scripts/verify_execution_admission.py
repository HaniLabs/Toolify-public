#!/usr/bin/env python3
"""Actual Cua discovery/validation and saved-Go admission on a private service.

The agent-authored catalog source includes a bounded delay after its read, solely
to hold an execution slot deterministically. No main-service state is changed.
"""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import pathlib
import secrets
import socket
import subprocess
import threading
import time
import urllib.parse
import uuid
from http.server import ThreadingHTTPServer
from client import ROOT, call
from verify_fixture import Browser


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', type=pathlib.Path, default=ROOT/'work/workflow-admission')
    parser.add_argument('--output', type=pathlib.Path, default=ROOT/'outputs/execution-admission-cua.json')
    args = parser.parse_args()
    module_spec = importlib.util.spec_from_file_location('admission_fixture', ROOT/'examples/catalog/server.py')
    module = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(module)
    requests = []
    request_lock = threading.Lock()

    class Handler(module.Handler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path == '/api/catalog':
                with request_lock:
                    requests.append(urllib.parse.parse_qs(parsed.query).get('q', [''])[0])
            super().do_GET()

    fixture = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=fixture.serve_forever, daemon=True).start()
    origin = f'http://127.0.0.1:{fixture.server_port}'
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    state = ROOT/'work'/('admission-'+uuid.uuid4().hex[:10])
    state.mkdir(mode=0o700)
    agent_token = secrets.token_hex(32)
    (state/'principals.json').write_text(json.dumps({agent_token: 'agent'}))
    (state/'principals.json').chmod(0o600)
    endpoint = f'http://127.0.0.1:{port}'
    log = (state/'service.log').open('w')
    process = browser = None
    previous = {k: os.environ.get(k) for k in ('WORKFLOW_URL', 'WORKFLOW_TOKEN')}
    checks, versions, evidence, jobs = {}, {}, {}, {}

    def start(running=2, memory=256, queued=1):
        nonlocal process
        process = subprocess.Popen([str(args.binary), 'serve', '--state', str(state), '--addr', f'127.0.0.1:{port}',
                                    '--go', str(ROOT/'work/tools/go/bin/go'), '--cua', str(ROOT/'work/venv/bin/cua-driver'),
                                    '--max-running-workflows', str(running), '--workflow-memory-mib', str(memory),
                                    '--max-queued-workflows', str(queued)], stdout=log, stderr=log)
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError('Private service exited; inspect '+str(state/'service.log'))
            try:
                os.environ['WORKFLOW_TOKEN'] = (state/'owner.token').read_text().strip()
                caps = call('capabilities')['execution_admission']
                assert caps['limits'] == {'max_running': running, 'memory_mib': memory, 'max_queued': queued}
                return caps
            except Exception:
                time.sleep(.1)
        raise RuntimeError('Private service unavailable')

    def stop():
        process.terminate()
        process.wait(timeout=45)

    def sent(query):
        with request_lock:
            return query in requests

    def poll(fn, predicate, seconds=15):
        deadline = time.monotonic()+seconds
        while time.monotonic() < deadline:
            value = fn()
            if predicate(value):
                return value
            time.sleep(.04)
        raise AssertionError(('Timed out', value))

    def get(job):
        return call('job.get', account_id=job['account_id'], job_id=job['id'])

    def wait(job):
        return poll(lambda: get(job), lambda v: v['state'] not in ('queued', 'running'))

    def run(account, query, delay=0, delegated=False):
        owner = os.environ['WORKFLOW_TOKEN']
        if delegated:
            os.environ['WORKFLOW_TOKEN'] = agent_token
        try:
            return call('workflow.run', account_id=account, workflow_name='admission-catalog', input={'query': query, 'delay_ms': delay})
        finally:
            os.environ['WORKFLOW_TOKEN'] = owner

    def holding(query, delay=8000):
        job = run('a', query, delay)
        poll(lambda: get(job), lambda v: v['state'] == 'running' and sent(query))
        return job

    def queued(job, query):
        current = get(job)
        assert current['state'] == 'queued' and not current['admission'].get('admitted_at'), current
        assert current['admission']['memory_mib'] == 256 and current['admission']['queued_at']
        assert not current.get('result') and not current.get('capture_run_id') and not sent(query), current
        return current

    def cancel(job):
        return call('job.cancel', account_id=job['account_id'], job_id=job['id'])

    def refused(fn, text):
        try:
            fn()
        except RuntimeError as error:
            assert text in str(error), error
            return
        raise AssertionError('Expected refusal: '+text)

    try:
        os.environ['WORKFLOW_URL'] = endpoint
        caps = start()
        source = (ROOT/'examples/brokercatalog/workflow.go').read_text()
        source = source.replace('Query string `json:"query"`', 'Query string `json:"query"`\n DelayMS int `json:"delay_ms"`', 1)
        source = source.replace('payload, _ :=', 'if input.DelayMS < 0 || input.DelayMS > 10000 { return fmt.Errorf("invalid test delay") }\n payload, _ :=', 1)
        source = source.replace('return json.NewEncoder(os.Stdout).Encode(value)', 'time.Sleep(time.Duration(input.DelayMS)*time.Millisecond)\n return json.NewEncoder(os.Stdout).Encode(value)')
        rule = {'id': 'catalog.lookup', 'url': origin+'/api/catalog', 'method': 'GET', 'network': 'loopback',
                'read_only': True, 'auth': False, 'query': {'q': {'required': True, 'max_bytes': 200}}, 'max_calls': 1, 'max_response_bytes': 65536}
        for account in ('a', 'b', 'c'):
            call('environment.put', id='env-'+account, kind='browser', origins=[origin], http_rules=[rule])
            call('account.put', id=account, environment_id='env-'+account, principals=['agent'],
                 grants={'agent': ['workflow.run', 'workflow.resolve', 'job.get']}, http_operations={'agent': ['catalog.lookup']})
            browser = Browser(account)
            discovery = browser.run
            browser.action('browser_navigate', url=origin+'/')
            observed = browser.search('blue')
            browser.stop()
            browser = None
            spec = dict(account_id=account, name='admission-catalog', description='Controlled admission and Cua outcome check', mode='http',
                        transport='broker', operations=['catalog.lookup'], read_only=True, requires_auth=False, timeout_seconds=20,
                        memory_mib=256, allowed_origins=[origin], evidence=[observed['outcome_evidence']], source=source)
            version = call('workflow.create', **spec)
            call('workflow.build', account_id=account, version_id=version['id'])
            browser = Browser(account)
            fresh = browser.run
            browser.action('browser_navigate', url=origin+'/')
            cases = [browser.search(q) for q in ('green', 'red')]
            browser.stop()
            browser = None
            for n, case in enumerate(cases):
                case['input']['delay_ms'] = 50+n*25
            version = call('workflow.validate', account_id=account, version_id=version['id'], cases=cases)
            assert version['validated'] and all(case['match'] for case in version['validation'])
            call('workflow.promote', account_id=account, version_id=version['id'], expected_revision=0)
            versions[account] = version['id']
            evidence[account] = {'discovery_run': discovery, 'validation_run': fresh, 'cases': cases}
            print('Fresh Cua/Go validation passed for account '+account, flush=True)
        checks['three_accounts_six_fresh_cua_go_comparisons'] = True
        # With two slots but only 256 MiB, memory capacity admits exactly one.
        first = holding('hold-fifo', 4000)
        second = run('b', 'queue-fifo')
        queued(second, 'queue-fifo')
        before = len(json.loads((state/'state.json').read_text())['jobs'])
        refused(lambda: run('c', 'queue-full'), 'queue is full')
        assert len(json.loads((state/'state.json').read_text())['jobs']) == before and not sent('queue-full')
        checks['memory_budget_queues_and_full_refuses_before_persistence'] = True
        cli = json.loads(subprocess.run([str(args.binary), 'call', '--state', str(state), '--url', endpoint, 'job.get'],
                         input=json.dumps({'account_id': 'b', 'job_id': second['id']}), capture_output=True, text=True, check=True).stdout)
        request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'job_get', 'arguments': {'account_id': 'b', 'job_id': second['id']}}}
        mcp = json.loads(subprocess.run([str(args.binary), 'mcp', '--state', str(state), '--url', endpoint],
                         input=json.dumps(request)+'\n', capture_output=True, text=True, check=True).stdout)['result']
        assert not mcp.get('isError'), mcp
        assert cli['admission'] == json.loads(mcp['content'][0]['text'])['admission'] == second['admission']
        assert cli['state'] == 'queued'
        checks['api_mcp_cli_queue_receipts_match'] = True
        first, second = wait(first), wait(second)
        assert first['state'] == second['state'] == 'completed', (first, second)
        assert second['admission']['admitted_at'] >= first['updated']
        assert second['result']['output']['query'] == 'queue-fifo' and second['result']['output']['items'] == []
        jobs['fifo'] = [first, second]
        checks['fifo_starts_after_release_and_completes_real_go'] = True

        first = holding('hold-cancel')
        second = run('b', 'never-canceled')
        queued(second, 'never-canceled')
        began = time.monotonic()
        canceled = cancel(second)
        assert time.monotonic()-began < 2 and canceled['state'] == 'canceled'
        queued_receipt = get(second)
        assert not queued_receipt['admission'].get('admitted_at') and not sent('never-canceled')
        third = run('c', 'after-cancel')
        queued(third, 'after-cancel')
        cancel(first)
        assert wait(third)['state'] == 'completed'
        jobs['canceled'] = queued_receipt
        checks['queued_cancel_releases_capacity_without_dispatch'] = True

        first = holding('hold-revoke')
        second = run('b', 'never-revoked', delegated=True)
        queued(second, 'never-revoked')
        call('account.revoke', account_id='b', principal='agent')
        revoked = wait(second)
        assert revoked['state'] in ('failed', 'canceled') and not revoked['admission'].get('admitted_at') and not sent('never-revoked'), revoked
        cancel(first)
        jobs['revoked'] = revoked
        checks['queued_principal_revocation_prevents_dispatch'] = True

        large = dict(spec, account_id='c', name='too-large', memory_mib=512)
        large_version = call('workflow.create', **large)
        before = len(json.loads((state/'state.json').read_text())['jobs'])
        refused(lambda: call('workflow.run', account_id='c', version_id=large_version['id'], input={'query': 'never-large'}), 'capacity')
        assert len(json.loads((state/'state.json').read_text())['jobs']) == before
        checks['impossible_reservation_refused_before_persistence'] = True

        first = holding('hold-restart')
        second = run('c', 'never-restarted')
        queued(second, 'never-restarted')
        stop()
        start(running=1, memory=1024)
        interrupted = get(second)
        assert interrupted['state'] == 'failed' and not interrupted['admission'].get('admitted_at') and not sent('never-restarted'), interrupted
        assert get(jobs['fifo'][1])['admission'] == jobs['fifo'][1]['admission']
        jobs['interrupted'] = interrupted
        checks['shutdown_restart_preserves_receipts_without_replaying_queue'] = True

        first = holding('hold-count', 3000)
        second = run('b', 'count-follower')
        queued(second, 'count-follower')
        first, second = wait(first), wait(second)
        assert first['state'] == second['state'] == 'completed' and second['admission']['admitted_at'] >= first['updated']
        checks['running_count_limits_even_when_memory_has_room'] = True

        first = holding('hold-schedule')
        schedule = call('schedule.create', account_id='c', version_id=versions['c'], input={'query': 'scheduled-queued'},
                        next=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=1)).isoformat())
        scheduled = poll(lambda: call('schedule.get', account_id='c', schedule_id=schedule['id']), lambda v: bool(v.get('last_job')))
        second = call('job.get', account_id='c', job_id=scheduled['last_job'])
        queued(second, 'scheduled-queued')
        cancel(first)
        assert wait(second)['state'] == 'completed'
        checks['scheduler_shares_execution_admission'] = True

        stop()
        start(running=1, memory=1024, queued=0)
        first = holding('hold-zero-queue')
        refused(lambda: run('b', 'never-zero-queue'), 'queue is full')
        cancel(first)
        normal = wait(run('b', 'green'))
        assert normal['state'] == 'completed' and normal['result']['output'] == evidence['b']['cases'][0]['expected']
        checks['zero_queue_refuses_when_busy_and_runs_when_free'] = True
        stop()
        assert 'DATA RACE' not in (state/'service.log').read_text()
        report = {'status': 'passed', 'scope': 'local macOS actual Cua discovery, six fresh saved-Go comparisons and service-wide execution admission; not a hard RAM quota or cross-platform proof',
                  'binary_sha256': hashlib.sha256(args.binary.read_bytes()).hexdigest(), 'private_state': str(state),
                  'checks': checks, 'capabilities': caps, 'versions': versions, 'evidence': evidence, 'jobs': jobs, 'race_detector_reported_errors': False}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2))
        print(json.dumps({'status': 'passed', 'checks': len(checks), 'report': str(args.output)}, indent=2))
    finally:
        if browser is not None:
            try:
                browser.stop()
            except Exception:
                pass
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=45)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        fixture.shutdown()
        fixture.server_close()
        log.close()
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


if __name__ == '__main__':
    main()
