#!/usr/bin/env python3
"""Continue the existing real Keyvault experiment after independent identity.

Never imports, approves, fills credentials or silently retries sign-in. Uses
only the retained private product service and its owner token. The source is
the existing agent-authored broker example, not generated from captured packets.
"""
import datetime
import hashlib
import json
import os
import argparse
import pathlib
import re
import subprocess
import urllib.request
from client import ROOT, call
from verify_fixture import Browser, wait_job
from private_permissions import read_private_token, validate_private_state

ROOT = pathlib.Path(__file__).resolve().parents[1]


def loopback_origin(value):
    match = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})", value)
    if not match or int(match.group(1)) > 65535:
        raise argparse.ArgumentTypeError("must be http://127.0.0.1:<valid-port>")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service-url", required=True, type=loopback_origin, help="Private product service URL on loopback")
    parser.add_argument("--state-dir", required=True, type=pathlib.Path, help="Private operator state directory (outside the source tree)")
    parser.add_argument("--owner-token-file", required=True, type=pathlib.Path, help="Owner token file outside the source tree")
    parser.add_argument("--preserve-file", action="append", required=True, type=pathlib.Path, help="File whose contents must remain unchanged; repeat for each file")
    parser.add_argument("--product-binary", required=True, type=pathlib.Path, help="Existing product CLI binary to invoke and monitor")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        home, token_file = validate_private_state(args.state_dir.expanduser(), args.owner_token_file.expanduser())
    except (OSError, ValueError) as error:
        parser.error(str(error))
    resolved_home, resolved_token = home.resolve(), token_file.resolve()
    if resolved_home == ROOT or ROOT in resolved_home.parents or resolved_token == ROOT or ROOT in resolved_token.parents:
        parser.error('state directory and owner token file must be outside the source tree')
    preserve_files = [path.expanduser().resolve() for path in args.preserve_file]
    binary = args.product_binary.expanduser().resolve()
    if not preserve_files or any(not path.is_file() for path in preserve_files):
        parser.error('every --preserve-file must name an existing regular file')
    if not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error('--product-binary must name an existing executable file')
    try:
        token = read_private_token(token_file)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if not token:
        parser.error('owner token file is empty')
    os.environ['WORKFLOW_URL'] = args.service_url
    os.environ['WORKFLOW_TOKEN'] = token
    receipt = json.loads((home / 'login-run.json').read_text())
    account, origin = receipt['account_id'], receipt['origin']
    try:
        origin = loopback_origin(origin)
    except (argparse.ArgumentTypeError, TypeError) as error:
        raise SystemExit('Retained receipt has no valid loopback fixture origin; refusing to continue.') from error
    if receipt.get('service_url') != args.service_url:
        raise SystemExit('Supplied service URL does not match the retained receipt; refusing to continue.')
    run = receipt['run_id']
    status = call('auth.login.get', account_id=account, run_id=run)
    if status['phase'] != 'identity-verified' or not status['identity_verified']:
        raise SystemExit('Actual provider fill and independent identity verification must finish first.')
    prior = home / 'keyvault-authenticated-go.json'
    if prior.exists():
        raise SystemExit('Prior verification report retained; inspect it before another experiment.')
    baseline = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in preserve_files + [binary]}
    checks = {}
    report = {'status': 'running', 'started_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'checks': checks, 'account_id': account, 'discovery_run': run,
              'scope': 'Actual generated-test-password Cua login followed by scoped-cookie handoff, protected browser discovery, fresh UI/Go comparison and routine authenticated execution. No production-provider or unattended-login claim.'}
    browser = None
    def fixture_counts():
        with urllib.request.urlopen(origin + '/fixture/status', timeout=3) as response:
            return json.load(response)
    def save():
        prior.write_text(json.dumps(report, indent=2) + '\n')
    try:
        counts = fixture_counts()
        assert counts['attempted'] == counts['successful'] == 1, 'Expected exactly one successful test login'
        checks['one_actual_test_password_submission'] = True
        checks['provider_fill_and_independent_identity_precondition'] = True
        browser = Browser(account, run)
        for query in ('blue', 'notebook'):
            browser.search(query)
        events = call('evidence.search', account_id=account, run_id=run, kind='Network.requestWillBeSent', limit=200)['events']
        refs = [event['run_id'] + '/' + event['id'] for event in events if event['data'].get('url', '').startswith(origin + '/private/catalog?')]
        assert len(refs) >= 2
        report['discovery_evidence'] = refs
        report['discovery_coverage'] = browser.stop()
        browser = None
        checks['actual_authenticated_cua_discovery'] = True
        source = (ROOT / 'examples/brokercatalog/workflow.go').read_text()
        version = call('workflow.create', account_id=account, name='keyvault-catalog',
                       description='Controlled real Keyvault login to scoped-cookie broker Go validation',
                       source=source, evidence=refs, mode='http', transport='broker',
                       operations=['catalog.lookup'], read_only=True, requires_auth=True,
                       timeout_seconds=5, allowed_origins=[origin])
        report['version_id'] = version['id']; save()
        version = call('workflow.build', account_id=account, version_id=version['id'])
        browser = Browser(account)
        report['validation_run'] = browser.run; save()
        browser.action('browser_navigate', url=origin + '/private')
        browser.handoff()
        cases = [browser.search(query) for query in ('green', 'red', 'absent')]
        report['validation_coverage'] = browser.stop()
        browser = None
        version = call('workflow.validate', account_id=account, version_id=version['id'], cases=cases)
        assert version['validated']
        report['fresh_cases'] = len(cases)
        checks['three_fresh_protected_cua_go_comparisons'] = True
        checks['profile_reopen_and_independent_scoped_cookie_handoff'] = True
        assert fixture_counts() == counts
        checks['no_repeated_password_submission_during_validation'] = True
        execution = wait_job(account, call('workflow.run', account_id=account, version_id=version['id'], input={'query': 'blue'}))
        assert execution['state'] == 'completed'
        report['execution'] = execution
        checks['routine_authenticated_go_execution'] = True
        request = {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': 'job_get', 'arguments': {'account_id': account, 'job_id': execution['id']}}}
        mcp = subprocess.run([str(binary), 'mcp', '--url', os.environ['WORKFLOW_URL']], input=json.dumps(request) + '\n', text=True, capture_output=True, check=True, timeout=10)
        result = json.loads(mcp.stdout)['result']
        assert not result.get('isError') and json.loads(result['content'][0]['text'])['state'] == 'completed'
        cli = subprocess.run([str(binary), 'call', '--url', os.environ['WORKFLOW_URL'], 'job.get'], input=json.dumps({'account_id': account, 'job_id': execution['id']}), text=True, capture_output=True, check=True, timeout=10)
        assert json.loads(cli.stdout)['state'] == 'completed'
        checks['api_mcp_cli_completed_job'] = True
        # Expiry is a local fixture control. The routine run must stop at the
        # authentication boundary without making another password submission.
        with urllib.request.urlopen(urllib.request.Request(origin + '/fixture/expire', data=b'', method='POST'), timeout=3) as response:
            assert response.status == 204
        expired = wait_job(account, call('workflow.run', account_id=account, version_id=version['id'], input={'query': 'notebook'}))
        assert expired['state'] == 'needs-sign-in'
        report['expired_job'] = {'id': expired['id'], 'state': expired['state']}
        checks['expired_session_stops_for_sign_in_without_retry'] = fixture_counts() == counts
        call('job.cancel', account_id=account, job_id=expired['id'])
        report['status'] = 'passed'
    except BaseException as error:
        report['status'] = 'failed'; report['failure_type'] = type(error).__name__
        raise
    finally:
        if browser is not None:
            try: browser.stop()
            except Exception: report['cleanup_unverified'] = True; report['status'] = 'failed'
        checks['operator_supplied_monitored_files_and_product_binary_preserved'] = all(path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == digest for path, digest in baseline.items())
        if not all(checks.values()): report['status'] = 'failed'
        report['finished_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        save()
    assert report['status'] == 'passed'
    print(json.dumps({'status': 'passed', 'checks': len(checks), 'fresh_cases': report['fresh_cases']}))


if __name__ == '__main__':
    main()
