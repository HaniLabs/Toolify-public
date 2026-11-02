#!/usr/bin/env python3
"""Controlled local Cua Spaces browser-binding prerequisite, without Keyvault setup.
This does not enable Spaces browser capture or credential delivery in the product.
"""
import datetime
import hashlib
import http.server
import json
import os
import pathlib
import secrets
import select
import socket
import subprocess
import threading
import time
import uuid

from client import ROOT


class MCP:
    def __init__(self, argv, env, log):
        self.process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=log, env=env, cwd=ROOT)
        self.buffer = b''
        self.sequence = 0
        try:
            self.info = self.rpc('initialize', {'protocolVersion': '2025-06-18', 'capabilities': {},
                                'clientInfo': {'name': 'workflow-binding-verifier', 'version': '0.1'}})
        except Exception:
            self.process.terminate()
            try:
                self.process.wait(10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(10)
            raise

    def rpc(self, method, params):
        self.sequence += 1
        self.process.stdin.write((json.dumps({'jsonrpc': '2.0', 'id': self.sequence,
                                             'method': method, 'params': params}) + '\n').encode())
        self.process.stdin.flush()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if b'\n' not in self.buffer:
                remaining = deadline - time.monotonic()
                if not select.select([self.process.stdout], [], [], max(0, remaining))[0]:
                    break
                chunk = os.read(self.process.stdout.fileno(), 65536)
                if not chunk:
                    raise RuntimeError('MCP exited')
                self.buffer += chunk
                if len(self.buffer) > 16 << 20:
                    raise RuntimeError('MCP response exceeded bound')
                continue
            line, self.buffer = self.buffer.split(b'\n', 1)
            response = json.loads(line)
            if response.get('id') != self.sequence:
                continue
            if 'error' in response:
                raise RuntimeError('MCP protocol error')
            return response['result']
        raise TimeoutError('MCP response timeout')

    def call(self, name, arguments):
        response = self.rpc('tools/call', {'name': name, 'arguments': arguments})
        value = response.get('structuredContent')
        if value is None:
            for part in response.get('content', []):
                if part.get('type') == 'text':
                    try:
                        value = json.loads(part['text'])
                        break
                    except ValueError:
                        pass
        if response.get('isError'):
            raise RuntimeError('Cua tool error: ' + name)
        if not isinstance(value, dict):
            raise RuntimeError('Missing structured Cua result: ' + name)
        return value

    def close(self):
        if self.process.poll() is not None:
            return
        self.process.stdin.close()
        try:
            self.process.wait(10)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            self.process.wait(10)
            raise RuntimeError('MCP required forced termination')


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def birth(pid):
    return subprocess.check_output(['ps', '-p', str(pid), '-o', 'lstart='], text=True).strip()


def wait_exit(pid):
    for _ in range(100):
        if subprocess.run(['kill', '-0', str(pid)], capture_output=True).returncode:
            return
        time.sleep(.1)
    raise RuntimeError('Owned browser did not exit')


def main():
    os.umask(0o077)
    home = ROOT / 'work' / ('sb-' + uuid.uuid4().hex[:8])
    home.mkdir(mode=0o700)
    cua = pathlib.Path(os.environ['WORKFLOW_KEYVAULT_CUA']).resolve()
    spacesd = cua.with_name('cua-spacesd')
    for binary in (cua, spacesd):
        subprocess.run(['/usr/bin/codesign', '--verify', '--strict', str(binary)],
                       check=True, capture_output=True)
    build = json.loads(subprocess.check_output([str(spacesd), 'build-info']))
    assert build['version'] == '0.7.0' and build['cua_driver_version'] == '0.38.0'
    relative = str(home.relative_to(ROOT))
    env = {k: v for k, v in os.environ.items() if not k.startswith('CUA_')}
    env.update(CUA_HOME=relative, CUA_TELEMETRY='0', CUA_SPACES_CLI=str(cua),
               CUA_DRIVER_BROWSER_PROFILE_ROOT=str(home / 'profiles'))
    token = secrets.token_hex(32)
    (home / 'token').write_text(token)
    endpoint_port = port()
    marker = 'binding-' + uuid.uuid4().hex
    page = ('''<!doctype html><title>Workflow binding fixture</title><label>Value
<input id="value"></label><button id="submit">Submit</button><pre id="result"></pre>
<script>document.querySelector('#submit').onclick=()=>document.querySelector('#result').textContent=
JSON.stringify({value:document.querySelector('#value').value,marker:%s})</script>''' % json.dumps(marker)).encode()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(page)))
            self.end_headers()
            self.wfile.write(page)

        def log_message(self, *_):
            pass

    fixture = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=fixture.serve_forever, daemon=True).start()
    url = f'http://127.0.0.1:{fixture.server_port}/'
    baseline = {f: hashlib.sha256((ROOT / f).read_bytes()).hexdigest()
                for f in ['.state/state.json', '.state/owner.token', 'work/workflow']}
    main_pid = subprocess.check_output(['/usr/sbin/lsof', '-tiTCP:7317', '-sTCP:LISTEN'], text=True).strip()
    main_birth = birth(main_pid)
    report = {'started_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'status': 'running', 'scope': 'Private local signed Cua Spaces and isolated browser fixture; no vault initialization, request, import, approval or credential use.',
              'spacesd': build, 'checks': {}, 'product_integration': False}
    checks = report['checks']
    log = (home / 'runtime.log').open('w')
    daemon = runtime = mcp = owner = None
    owned_pid = foreign_pid = None
    space = None
    session = 'workflow-spaces-' + uuid.uuid4().hex[:12]
    foreign_session = 'workflow-owner-' + uuid.uuid4().hex[:12]
    attach_session = 'workflow-attach-' + uuid.uuid4().hex[:12]

    def driver(tool, arguments):
        return mcp.call('call_tool', {'space': space, 'service': 'driver',
                                     'tool': tool, 'arguments': arguments})

    def window(call, pid):
        for _ in range(30):
            wins = call('list_windows', {'pid': pid})['windows']
            matches = [w for w in wins if w.get('pid') == pid and w.get('is_on_screen')
                       and w.get('bounds', {}).get('width', 0) > 300]
            if len(matches) == 1:
                return matches[0]['window_id']
            time.sleep(.25)
        raise RuntimeError('Exact owned window unavailable')

    def vault_status():
        data = subprocess.check_output([str(cua), '--json', 'keyvault', 'status'],
                                       cwd=ROOT, env=env, timeout=10)
        value = json.loads(data)
        assert value['server_verified'] and value['caller_first_party']
        assert not value['initialized'] and value['items'] == value['pending'] == 0

    try:
        daemon = subprocess.Popen([str(cua), '--state-dir', str(home / 'sandboxes'),
                    'daemon', 'start', '--foreground', '--socket', relative + '/cua.sock',
                    '--loopback', 'off'], cwd=ROOT, env=env, stdout=log, stderr=log)
        for _ in range(100):
            if (home / 'cua.sock').exists():
                break
            assert daemon.poll() is None
            time.sleep(.1)
        vault_status()
        runtime = subprocess.Popen([str(spacesd), '--listen', f'127.0.0.1:{endpoint_port}',
                    '--token-file', str(home / 'token'), '--data-dir', str(home / 'data'),
                    '--downloads-dir', str(home / 'downloads'), '--quic-port', '0',
                    '--cursor-probe', 'false'], cwd=ROOT, env=env, stdout=log, stderr=log)
        for _ in range(100):
            assert runtime.poll() is None
            try:
                with socket.create_connection(('127.0.0.1', endpoint_port), timeout=.2):
                    break
            except OSError:
                time.sleep(.1)
        mcp = MCP([str(cua), 'mcp', '--daemon', str(home / 'cua.sock')], env, log)
        assert mcp.info['serverInfo']['version'] == '0.7.0'
        added = mcp.call('add_space', {'url': f'http://127.0.0.1:{endpoint_port}',
                                     'token': token, 'name': 'workflow-binding-test'})
        space = added['id']
        assert space == f'direct:127.0.0.1:{endpoint_port}' and added['phase'] == 'ready'
        checks['signed_private_daemon_and_authenticated_space'] = True
        prepared = driver('browser_prepare', {'session': session, 'allow_launch': True,
                                             'profile': {'mode': 'isolated_new'}})
        owned_pid = prepared['prepared_pid']
        assert prepared['action'] == 'launched_isolated_browser'
        assert prepared['endpoint_ownership']['owner_pid'] == owned_pid
        assert not prepared['side_effects']['copied_profile_data']
        win = window(driver, owned_pid)
        bound = driver('get_browser_state', {'session': session, 'pid': owned_pid, 'window_id': win})
        assert bound['status'] == 'ok' and bound['binding_quality'] == 'exact'
        assert bound['endpoint_access_class'] == 'driver_owned' and len(bound['tabs']) == 1
        binding = {'session': session, 'target_id': bound['target_id'], 'tab_id': bound['tabs'][0]['tab_id']}
        checks['exact_owned_browser_binding'] = True
        driver('browser_navigate', {**binding, 'url': url})
        snap = lambda: driver('get_browser_state', {**binding, 'snapshot_format': 'semantic_v2'})
        observed = snap()
        field = next(r['ref'] for r in observed['refs'] if r['role'] == 'textbox' and r['name'] == 'Value')
        driver('browser_type', {**binding, 'ref': field, 'text': marker, 'replace': True})
        observed = snap()
        submit = next(r['ref'] for r in observed['refs'] if r['role'] == 'button' and r['name'] == 'Submit')
        driver('browser_click', {**binding, 'ref': submit})
        observed = snap()
        expected = json.dumps({'value': marker, 'marker': marker}, separators=(',', ':'))
        assert any(r.get('name') == expected for r in observed['content_refs'])
        checks['real_cua_type_submit_and_fresh_outcome'] = True
        # The runtime must refuse bad scoped handles, never choose a convenient tab.
        for key in ('session', 'target_id', 'tab_id'):
            try:
                wrong = driver('get_browser_state', {**binding, key: 'wrong-' + uuid.uuid4().hex})
                refused = wrong.get('status') == 'refused' or wrong.get('effect') == 'refused'
            except RuntimeError as error:
                refused = str(error).startswith('Cua tool error:')
            assert refused
            checks['wrong_' + key + '_refused'] = True
        assert any(r.get('name') == expected for r in snap()['content_refs'])
        checks['original_target_unchanged_after_refusals'] = True
        driver('end_session', {'session': session})
        wait_exit(owned_pid)
        checks['owned_browser_exited_on_session_end'] = True
        try:
            expired = driver('get_browser_state', binding)
            refused = expired.get('status') == 'refused' or expired.get('effect') == 'refused'
        except RuntimeError as error:
            refused = str(error).startswith('Cua tool error:')
        assert refused
        checks['ended_binding_cannot_be_reused'] = True
        # Independently owned 0.37.0 browser: detecting an endpoint is not authorization.
        owner = MCP([str(ROOT / 'work/venv/bin/cua-driver'), 'mcp', '--direct'], env, log)
        assert owner.info['serverInfo']['version'] == '0.37.0'
        foreign = owner.call('browser_prepare', {'session': foreign_session, 'allow_launch': True,
                                               'profile': {'mode': 'isolated_new'}})
        foreign_pid = foreign['prepared_pid']
        foreign_birth = birth(foreign_pid)
        foreign_window = window(owner.call, foreign_pid)
        attached = driver('browser_prepare', {'session': attach_session, 'pid': foreign_pid, 'allow_launch': False})
        assert attached['action'] == 'already_prepared' and attached['prepared_pid'] == foreign_pid
        assert not any(attached['side_effects'].values())
        refused = driver('get_browser_state', {'session': attach_session, 'pid': foreign_pid,
                                               'window_id': foreign_window})
        assert refused['status'] == 'refused' and refused['refusal']['code'] == 'browser_consent_required'
        checks['cross_driver_endpoint_does_not_grant_profile_access'] = True
        driver('end_session', {'session': attach_session})
        assert birth(foreign_pid) == foreign_birth
        owned_again = owner.call('get_browser_state', {'session': foreign_session,
                                  'pid': foreign_pid, 'window_id': foreign_window})
        assert owned_again['status'] == 'ok' and owned_again['binding_quality'] == 'exact'
        checks['foreign_browser_survives_spaces_session_end'] = True
        owner.call('end_session', {'session': foreign_session})
        wait_exit(foreign_pid)
        checks['original_owner_cleans_foreign_browser'] = True
        vault_status()
        checks['vault_still_empty_and_uninitialized'] = True
        report['status'] = 'passed'
    except Exception as error:
        report['status'] = 'failed'
        report['failure'] = type(error).__name__ + ': ' + str(error)
        raise
    finally:
        cleanup = []
        for client, sid, action in [(mcp, session, driver), (mcp, attach_session, driver), (owner, foreign_session, owner.call if owner else None)]:
            if client:
                try:
                    action('end_session', {'session': sid})
                except Exception as error:
                    cleanup.append(type(error).__name__)
                    if client.process.poll() is None:
                        client.process.terminate()
                        client.process.wait(10)
        for client in (mcp, owner):
            if client:
                try:
                    client.close()
                except Exception as error:
                    cleanup.append(type(error).__name__)
        for process in (runtime, daemon):
            if process and process.poll() is None:
                process.terminate()
                process.wait(20)
        for pid in (owned_pid, foreign_pid):
            if pid:
                try:
                    wait_exit(pid)
                except RuntimeError:
                    cleanup.append('browser_exit_unverified')
        fixture.shutdown()
        fixture.server_close()
        log.close()
        checks['private_runtime_cleanup'] = not cleanup
        checks['main_service_preserved'] = (all(hashlib.sha256((ROOT / f).read_bytes()).hexdigest() == h
                                               for f, h in baseline.items()) and birth(main_pid) == main_birth)
        if not all(checks.values()):
            report['status'] = 'failed'
        report['cleanup_errors'] = cleanup
        report['finished_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        (ROOT / 'outputs/spaces-browser-binding-checks.json').write_text(json.dumps(report, indent=2) + '\n')
    assert report['status'] == 'passed'
    print(json.dumps({'status': report['status'], 'checks': len(checks),
                      'report': 'outputs/spaces-browser-binding-checks.json'}))


if __name__ == '__main__':
    main()
