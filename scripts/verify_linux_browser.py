#!/usr/bin/env python3
"""Controlled Linux browser API, cookie handoff and saved Go checks in a delegated cgroup."""
import json, os, pathlib, socket, subprocess, sys, time, uuid
from client import ROOT, call
from linux_verification import linux_host

def main():
    assert linux_host() and os.environ.get('WORKFLOW_LINUX_CGROUP_ROOT')
    os.umask(0o077)
    state=ROOT/'work'/('browser-product-'+uuid.uuid4().hex[:10]);state.mkdir()
    cli=os.environ.get('WORKFLOW_LINUX_CUA')
    runtime=os.environ.get('WORKFLOW_LINUX_BROWSER_RUNTIME')
    go=os.environ.get('WORKFLOW_LINUX_GO')
    if not all((cli,runtime,go)):
        raise RuntimeError('WORKFLOW_LINUX_CUA, WORKFLOW_LINUX_BROWSER_RUNTIME and WORKFLOW_LINUX_GO must be configured')
    cfg={'CLI':cli,'Runtime':runtime}
    cfgpath=ROOT/'work/browser-config.json';cfgpath.write_text(json.dumps(cfg))
    binary=ROOT/'workflow'
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    fixturelog=(state/'fixture.log').open('w');log=(state/'service.log').open('w')
    fixture=subprocess.Popen([sys.executable,str(ROOT/'examples/catalog/server.py')],stdout=fixturelog,stderr=fixturelog)
    service=None
    report={'scope':'Controlled Linux Cua browser and saved Go. Synthetic DOM click explicitly selected; no Keyvault or production authentication proof.','checks':{}}
    checks=report['checks']
    def start():
        nonlocal service
        service=subprocess.Popen([str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',go,'--cua','missing-direct','--browser-spaces-cua',cfg['CLI'],'--browser-spaces-runtime',cfg['Runtime']],stdout=log,stderr=log)
        os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
        for _ in range(100):
            try:
                os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip()
                call('capabilities');return
            except OSError:
                assert service.poll() is None;time.sleep(.1)
        raise RuntimeError('Private service unavailable')
    try:
        time.sleep(.3);assert fixture.poll() is None,'Controlled fixture port unavailable'
        start();cap=call('capabilities')
        checks['configured_spaces_browser']=cap['spaces_browser']['configured']
        created=call('account.create',id='linux-browser',origins=['http://127.0.0.1:7320'],browser_runtime='spaces')
        run=call('capture.start',account_id='linux-browser')['run_id']
        call('capture.action',account_id='linux-browser',run_id=run,tool='browser_navigate',arguments={'url':'http://127.0.0.1:7320/'})
        request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'capture_action','arguments':{'account_id':'linux-browser','run_id':run,'tool':'get_browser_state','arguments':{'snapshot_format':'semantic_v2'}}}}
        mcp=subprocess.run([str(binary),'mcp','--url',os.environ['WORKFLOW_URL']],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True,timeout=30)
        result=json.loads(mcp.stdout)['result'];assert not result.get('isError');assert json.loads(result['content'][0]['text'])['result']['refs']
        checks['public_mcp_capture']=True
        cli=subprocess.run([str(binary),'call','--url',os.environ['WORKFLOW_URL'],'capture.get'],input=json.dumps({'account_id':'linux-browser','run_id':run}),capture_output=True,text=True,check=True,timeout=30)
        assert json.loads(cli.stdout)['state']=='running' and 'spaces_browser_ownership' not in cli.stdout
        checks['public_cli_capture_and_private_ownership']=True
        stop=call('capture.stop',account_id='linux-browser',run_id=run);assert stop['state']=='completed' and stop['profile_shutdown']['graceful_exit']
        checks['graceful_capture_cleanup']=True
        service.terminate();service.wait(45);start()
        assert call('account.get',account_id='linux-browser')['account']['environment_id']==created['environment']['id']
        run=call('capture.start',account_id='linux-browser')['run_id']
        assert call('capture.stop',account_id='linux-browser',run_id=run)['state']=='completed'
        checks['restart_profile_reopen']=True
        print('Linux controlled cookie handoff and Go comparison',flush=True)
        subprocess.run([sys.executable,'scripts/verify_fixture.py','--auth','--broker','--browser-runtime','spaces','--input-route','dom_event','--output',str(ROOT/'outputs/linux-browser-auth-go.json')],check=True,timeout=360)
        checks['three_fresh_go_ui_comparisons_and_identity_recovery']=True
        service.terminate();service.wait(45)
        print('Linux interactive saved Go and delegated authority',flush=True)
        subprocess.run([sys.executable,'scripts/verify_interactive_product.py','--binary',str(binary),'--spaces-config',str(cfgpath),'--input-route','dom_event','--output',str(ROOT/'outputs/linux-browser-interactive-go.json')],check=True,timeout=360)
        checks['interactive_go_validation_schedule_revocation']=True
        auth=json.loads((ROOT/'outputs/linux-browser-auth-go.json').read_text())
        interactive=json.loads((ROOT/'outputs/linux-browser-interactive-go.json').read_text())
        executions=[c['execution'] for c in auth['version']['validation']+interactive['validation']]
        executions += [auth['execution']['result']['execution'],auth['recovery']['resumed_job']['result']['execution'],interactive['routine_job']['result']['execution']]
        for execution in executions:
            assert execution['cgroup_limits_applied'] and execution['limits_applied'] and execution['child_exited'] and len(execution['namespaces'])==6,execution
        checks['kernel_limits_and_child_exit_verified']=True
        report['verified_executions']=len(executions)
        report['passed']=all(checks.values())
    finally:
        if service and service.poll() is None:service.terminate();service.wait(45)
        fixture.terminate();fixture.wait(10);log.close();fixturelog.close()
        (ROOT/'outputs/linux-browser-product.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))

if __name__=='__main__':main()
