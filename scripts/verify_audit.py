#!/usr/bin/env python3
"""Real Cua/Go workflow and owner audit retrieval on a private service."""
import datetime
import argparse
import hashlib
import json
import os
import pathlib
import socket
import subprocess
import time
import uuid
from client import ROOT, call


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=pathlib.Path, help='Verify this prebuilt binary without rebuilding it')
    parser.add_argument('--output', type=pathlib.Path, default=ROOT / 'outputs/audit-checks.json')
    parser.add_argument('--fixture-output', type=pathlib.Path, default=ROOT / 'outputs/audit-cua-go.json')
    options = parser.parse_args()
    os.umask(0o077)
    home = ROOT / 'work' / ('audit-' + uuid.uuid4().hex[:10])
    home.mkdir(mode=0o700)
    binary = options.binary.resolve() if options.binary else ROOT / 'work/workflow-audit'
    env = {**os.environ, 'GOMODCACHE': str(ROOT / 'work/go-mod-cache')}
    if not options.binary:
        subprocess.run([str(ROOT / 'work/tools/go/bin/go'), 'build', '-o', str(binary), './cmd/workflow'], cwd=ROOT, env=env, check=True)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    url = f'http://127.0.0.1:{port}'
    saved = {key: os.environ.get(key) for key in ('WORKFLOW_URL', 'WORKFLOW_TOKEN')}
    baseline = {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in ('.state/state.json', '.state/owner.token', 'work/workflow')}
    process = None
    log = (home / 'service.log').open('w')
    checks = {}
    report = {'status': 'running', 'started_at': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'checks': checks, 'scope': 'Actual private product API/MCP/CLI completion-audit metadata and write-health verification, with real Cua browser evidence and saved Go execution. No universal crash completeness, tamper resistance, or business outcome claim from an audit success flag.'}
    report['binary_sha256'] = hashlib.sha256(binary.read_bytes()).hexdigest()
    report['source_head_at_verification'] = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    report['prebuilt_binary'] = bool(options.binary)

    def start():
        nonlocal process
        process = subprocess.Popen([str(binary), 'serve', '--state', str(home / 'state'), '--addr', f'127.0.0.1:{port}', '--go', str(ROOT / 'work/tools/go/bin/go'), '--cua', str(ROOT / 'work/venv/bin/cua-driver')], cwd=ROOT, stdout=log, stderr=log)
        os.environ['WORKFLOW_URL'] = url
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError('Private audit service exited')
            try:
                os.environ['WORKFLOW_TOKEN'] = (home / 'state/owner.token').read_text().strip()
                call('capabilities')
                return
            except (OSError, RuntimeError):
                time.sleep(.1)
        raise RuntimeError('Private audit service did not become ready')

    def denied(operation, **args):
        try:
            call(operation, **args)
        except RuntimeError:
            return True
        raise AssertionError('Unexpected acceptance: ' + operation)

    def pages(**filters):
        rows = []
        page = call('audit.query', limit=3, **filters)
        end = page['snapshot_bytes']
        cursors = set()
        while True:
            assert page['snapshot_bytes'] == end and page['scanned_bytes'] <= 1048576
            rows.extend(page['entries'])
            if not page['has_more']:
                return rows
            cursor = page['next_cursor']
            assert cursor not in cursors
            cursors.add(cursor)
            page = call('audit.query', limit=3, after=cursor, **filters)

    try:
        start()
        subprocess.run([str(ROOT / 'work/venv/bin/python'), 'scripts/verify_fixture.py', '--broker', '--output', str(options.fixture_output)], cwd=ROOT, check=True, timeout=240)
        fixture = json.loads(options.fixture_output.read_text())
        account = fixture['account_id']
        assert fixture['version']['validated'] and fixture['execution']['state'] == 'completed'
        checks['real_cua_discovery_three_fresh_go_comparisons_and_execution'] = True
        # Read an actually captured, retrievable source artifact. Action-result
        # originals are deliberately not exposed by evidence.artifact, and
        # screenshots are optional in the semantic Cua fixture.
        events = call('evidence.search', account_id=account, run_id=fixture['discovery_run'], kind='Debugger.source', limit=20)['events']
        event = next(item for item in events if item.get('protected_artifact'))
        event_ref = event['run_id'] + '/' + event['id']
        assert call('evidence.artifact', account_id=account, event_ref=event_ref)
        rows = pages(account_id=account)
        for operation in ('capture.start', 'capture.action', 'capture.stop', 'evidence.search', 'evidence.artifact', 'workflow.create', 'workflow.build', 'workflow.validate', 'workflow.run', 'job.get'):
            assert any(row['operation'] == operation and row.get('success') is True for row in rows), operation
        assert any(row.get('event_ref') == event_ref for row in rows)
        for _ in range(50):
            worker_rows = pages(account_id=account, operation='workflow.worker')
            if any(row.get('job_id') == fixture['execution']['id'] and row.get('job_state') == 'completed' for row in worker_rows):
                break
            time.sleep(.05)
        else:
            raise AssertionError('Saved Go worker completion missing')
        checks['real_execution_and_evidence_access_completion_records'] = True
        assert all(set(row) <= {'offset', 'at', 'principal', 'operation', 'account_id', 'phase', 'success', 'run_id', 'job_id', 'version_id', 'event_ref', 'job_state'} for row in rows)
        checks['bounded_projection_and_snapshot_pagination'] = True
        due = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=1)).isoformat()
        schedule = call('schedule.create', account_id=account, version_id=fixture['version']['id'], input={'query': 'blue'}, next=due, interval_seconds=0)
        for _ in range(150):
            scheduled = call('schedule.get', account_id=account, schedule_id=schedule['id'])
            if scheduled.get('last_job'):
                job = call('job.get', account_id=account, job_id=scheduled['last_job'])
                if job['state'] == 'completed' and any(row.get('job_id') == job['id'] and row.get('job_state') == 'completed' for row in pages(account_id=account, operation='workflow.worker')):
                    break
            time.sleep(.1)
        else:
            raise AssertionError('Scheduled worker audit missing')
        checks['scheduled_saved_go_worker_observation'] = True

        assert len({row['offset'] for row in rows}) == len(rows)
        owner = os.environ['WORKFLOW_TOKEN']
        agent = call('principal.token.create', principal='fixture-agent', label='audit verification', expires_in_seconds=600)['token']
        os.environ['WORKFLOW_TOKEN'] = agent
        for operation in ('audit.query', 'audit.status'):
            denied(operation)
        call('evidence.search', account_id=account, run_id=fixture['discovery_run'], limit=1)
        denied('evidence.artifact', account_id=account, event_ref=event_ref)
        os.environ['WORKFLOW_TOKEN'] = owner
        checks['owner_only_audit_and_protected_artifact_denial'] = True
        denied('account.access', account_id=account, principals=['fixture-agent'], grants={'fixture-agent': ['audit.query']})
        checks['audit_cannot_be_delegated'] = True
        rows = pages(principal='fixture-agent')
        assert any(row['operation'] == 'evidence.search' and row.get('success') is True for row in rows)
        assert any(row['operation'] == 'evidence.artifact' and row.get('success') is False for row in rows)
        assert any(row['operation'] == 'audit.query' and row.get('success') is False for row in rows)
        checks['authenticated_principal_and_denial_records'] = True
        first = call('audit.query', limit=1)
        assert first['has_more']
        denied('audit.query', after=first['next_cursor'], principal='different')
        denied('audit.query', after=first['next_cursor'] + 'x')
        checks['cursor_tampering_and_filter_changes_refused'] = True
        cli = subprocess.run([str(binary), 'call', '--url', url, 'audit.query'], input=json.dumps({'account_id': account, 'operation': 'workflow.run'}), text=True, capture_output=True, check=True, timeout=10)
        assert json.loads(cli.stdout)['entries']
        request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'audit_query', 'arguments': {'account_id': account, 'operation': 'evidence.artifact'}}}
        mcp = subprocess.run([str(binary), 'mcp', '--url', url], input=json.dumps(request) + '\n', text=True, capture_output=True, check=True, timeout=10)
        result = json.loads(mcp.stdout)['result']
        assert not result.get('isError') and json.loads(result['content'][0]['text'])['entries']
        checks['cli_and_mcp_audit_retrieval'] = True
        status = call('audit.status')
        assert status['synced_writes_since_start'] > 0 and status['failed_writes_since_start'] == 0 and not status['writer_fenced']
        assert 'unknown' in status['historical_completeness']
        checks['synced_write_health_without_completeness_claim'] = True
        process.terminate(); process.wait(timeout=30); start()
        denied('audit.query', after=first['next_cursor'])
        assert pages(account_id=account, operation='workflow.run')
        checks['restart_retains_records_and_expires_cursors'] = True
        # Exact isolated-file replacement simulates unavailable/replaced logging.
        # The original is preserved and restored, not deleted or rewritten.
        audit = home / 'state/audit.jsonl'
        backup = audit.with_suffix('.preserved')
        audit.rename(backup)
        audit.mkdir(mode=0o700)
        assert call('capabilities')
        status = call('audit.status')
        assert status['writer_fenced'] and status['failed_writes_since_start'] >= 1
        audit.rmdir(); backup.rename(audit)
        assert call('audit.status')['writer_fenced']
        checks['write_failure_visible_without_relabeling_completed_operation'] = True
        process.terminate(); process.wait(timeout=30); start()
        assert not call('audit.status')['writer_fenced'] and pages(account_id=account, operation='workflow.run')
        checks['preserved_log_readable_after_explicit_restart'] = True
        contents = audit.read_text()
        assert owner not in contents and agent not in contents
        checks['owner_and_agent_tokens_absent_from_audit'] = True
        report['status'] = 'passed'
    except BaseException as error:
        report['status'] = 'failed'
        report['failure_type'] = type(error).__name__
        raise
    finally:
        if process and process.poll() is None:
            process.terminate(); process.wait(timeout=30)
        log.close()
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        checks['main_state_token_and_binary_preserved'] = all(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest for name, digest in baseline.items())
        if not all(checks.values()):
            report['status'] = 'failed'
        report['finished_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        options.output.write_text(json.dumps(report, indent=2) + '\n')
    assert report['status'] == 'passed'
    print(json.dumps({'status': report['status'], 'checks': len(checks)}))


if __name__ == '__main__':
    main()
