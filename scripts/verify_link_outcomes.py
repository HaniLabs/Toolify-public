#!/usr/bin/env python3
"""Real Cua and Go integration of bounded structural link outcomes.

This uses an isolated service and owned loopback fixture; it is not evidence
that any public provider or particular website has passed validation.
"""
import argparse
import copy
import json
import os
import socket
import subprocess
import time
import urllib.request
import uuid

from client import ROOT, call

ORIGIN = 'http://127.0.0.1:7326'
EXPECTED = [{'headline': f'{n} result', 'url': ORIGIN + '/stories/' + slug}
            for n, slug in [('First', 'first'), ('Second', 'second'),
                            ('Third', 'third'), ('Fourth', 'fourth'),
                            ('Fifth', 'fifth')]]


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--binary', default=str(ROOT / 'work' / 'workflow-link-outcomes'))
    p.add_argument('--output', default=str(ROOT / 'outputs' / 'link-outcome-checks.json'))
    args = p.parse_args()
    state = ROOT / 'work' / ('link-outcomes-' + uuid.uuid4().hex[:10])
    state.mkdir(mode=0o700)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    saved = {k: os.environ.get(k) for k in ('WORKFLOW_URL', 'WORKFLOW_TOKEN')}
    os.environ['WORKFLOW_URL'] = f'http://127.0.0.1:{port}'
    log = (state / 'service.log').open('w')
    fixture_log = (state / 'fixture.log').open('w')
    service = fixture = None
    active = []
    report = {'status': 'incomplete', 'scope': 'owned loopback fixture, real Cua and brokered Go; structural DOM link results', 'state_directory': str(state)}

    def refused(fn):
        try:
            fn()
        except RuntimeError:
            return True
        raise AssertionError('Expected operation to be refused')

    def set_fixture(variant):
        with urllib.request.urlopen(ORIGIN + '/__test/' + variant, timeout=3) as response:
            assert response.read() == b'ok'

    def wait_job(job):
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            job = call('job.get', account_id='links', job_id=job['id'])
            if job['state'] not in ('queued', 'running'):
                return job
            time.sleep(.15)
        raise AssertionError('Job did not settle')

    def start_capture():
        run = call('capture.start', account_id='links')['run_id']
        active.append(run)
        call('capture.action', account_id='links', run_id=run, tool='browser_navigate', arguments={'url': ORIGIN + '/'})
        return run

    def observe(run):
        return call('capture.action', account_id='links', run_id=run, tool='browser_links', arguments={})

    def finish(run):
        result = call('capture.stop', account_id='links', run_id=run)
        active.remove(run)
        assert result['state'] == 'completed' and not result.get('cleanup_error'), result

    try:
        # Refuse to attach to or stop a pre-existing fixture on the user's host.
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(('127.0.0.1', 7326))
        fixture = subprocess.Popen([str(ROOT / 'work/venv/bin/python'), str(ROOT / 'examples/linkcatalog/server.py')], stdout=fixture_log, stderr=fixture_log)
        for _ in range(100):
            try:
                set_fixture('normal')
                break
            except OSError:
                if fixture.poll() is not None:
                    raise RuntimeError('Owned fixture exited')
                time.sleep(.1)
        else:
            raise RuntimeError('Owned fixture did not start')

        service = subprocess.Popen([args.binary, 'serve', '--state', str(state), '--addr', f'127.0.0.1:{port}', '--go', str(ROOT / 'work/tools/go/bin/go'), '--cua', str(ROOT / 'work/venv/bin/cua-driver')], stdout=log, stderr=log)
        for _ in range(100):
            try:
                os.environ['WORKFLOW_TOKEN'] = (state / 'owner.token').read_text().strip()
                call('capabilities')
                break
            except Exception:
                if service.poll() is not None:
                    raise RuntimeError('Owned service exited')
                time.sleep(.1)
        else:
            raise RuntimeError('Owned service did not start')

        call('environment.put', id='links-env', kind='browser', origins=[ORIGIN],
             link_outcome={'page_url': ORIGIN + '/', 'attribute': 'data-editable', 'value': 'headline', 'count': 5},
             http_rules=[{'id': 'links.read', 'url': ORIGIN + '/api/stories', 'method': 'GET', 'network': 'loopback', 'read_only': True, 'auth': False, 'max_calls': 1, 'max_response_bytes': 65536}])
        call('account.put', id='links', environment_id='links-env')

        run = start_capture()
        discovery = observe(run)
        assert discovery['result'] == EXPECTED, discovery
        finish(run)
        version = call('workflow.create', account_id='links', name='links-five', mode='http', transport='broker', operations=['links.read'], allowed_origins=[ORIGIN], read_only=True, timeout_seconds=20, evidence=[discovery['evidence_ref']], source=(ROOT / 'examples/linkcatalog/workflow.go').read_text())
        version = call('workflow.build', account_id='links', version_id=version['id'])

        # The same fresh protected outcomes must not validate a program that
        # emits a matching constant without making an authorized read.
        literal = json.dumps(json.dumps(EXPECTED, separators=(',', ':')))
        constant_source = 'package main\nimport "fmt"\nfunc main() { fmt.Print(' + literal + ') }\n'
        constant = call('workflow.create', account_id='links', name='links-constant', mode='http', transport='broker', operations=['links.read'], allowed_origins=[ORIGIN], read_only=True, timeout_seconds=20, evidence=[discovery['evidence_ref']], source=constant_source)
        constant = call('workflow.build', account_id='links', version_id=constant['id'])

        cases = []
        for _ in range(2):
            run = start_capture()
            observation = observe(run)
            assert observation['result'] == EXPECTED, observation
            finish(run)
            cases.append({'input': {}, 'expected': copy.deepcopy(EXPECTED), 'outcome_evidence': observation['evidence_ref']})
        try:
            call('workflow.validate', account_id='links', version_id=constant['id'], cases=cases)
        except RuntimeError as error:
            if 'successful authorized broker GET' not in str(error):
                raise
            report['no_broker_read_refused'] = True
        else:
            raise AssertionError('constant output validated without a broker read')
        report['same_capture_refused'] = refused(lambda: call('workflow.validate', account_id='links', version_id=version['id'], cases=[cases[0], cases[0]]))
        stale = copy.deepcopy(cases)
        stale[0]['outcome_evidence'] = discovery['evidence_ref']
        report['discovery_capture_refused'] = refused(lambda: call('workflow.validate', account_id='links', version_id=version['id'], cases=stale))
        forged = copy.deepcopy(cases)
        forged[0]['expected'][0]['url'] = ORIGIN + '/stories/forged'
        report['forged_url_refused'] = refused(lambda: call('workflow.validate', account_id='links', version_id=version['id'], cases=forged))
        forged = copy.deepcopy(cases)
        forged[0]['expected'][0]['headline'] = 'Invented headline'
        report['forged_headline_refused'] = refused(lambda: call('workflow.validate', account_id='links', version_id=version['id'], cases=forged))
        forged = copy.deepcopy(cases)
        forged[0]['expected'].reverse()
        report['forged_order_refused'] = refused(lambda: call('workflow.validate', account_id='links', version_id=version['id'], cases=forged))

        version = call('workflow.validate', account_id='links', version_id=version['id'], cases=cases)
        assert version['validated'] and all(c['match'] for c in version['validation']), version
        job = wait_job(call('workflow.run', account_id='links', version_id=version['id'], input={}))
        assert job['state'] == 'completed' and job['result']['output'] == EXPECTED, job
        report.update(version_id=version['id'], validation=version['validation'], job=job)

        set_fixture('changed')
        job = wait_job(call('workflow.run', account_id='links', version_id=version['id'], input={}))
        changed = copy.deepcopy(EXPECTED)
        changed[0] = {'headline': 'Updated first result', 'url': ORIGIN + '/stories/updated'}
        assert job['state'] == 'completed' and job['result']['output'] == changed, job
        report['changed_live_result'] = job

        set_fixture('duplicate')
        run = start_capture()
        report['duplicate_link_refused'] = refused(lambda: observe(run))
        finish(run)
        report['status'] = 'passed'
    finally:
        for run in active:
            try:
                call('capture.stop', account_id='links', run_id=run)
            except Exception:
                pass
        for process in (service, fixture):
            if process and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=45)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    report['forced_shutdown'] = True
        log.close()
        fixture_log.close()
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        with open(args.output, 'w') as output:
            json.dump(report, output, indent=2)
            output.write('\n')
    print(json.dumps({'status': report['status'], 'report': args.output}), flush=True)


if __name__ == '__main__':
    main()
