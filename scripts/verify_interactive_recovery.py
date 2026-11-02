#!/usr/bin/env python3
"""Controlled identity recovery in the same Cua browser and saved Go job."""
import json, os, pathlib, secrets, socket, subprocess, time, uuid
from concurrent.futures import ThreadPoolExecutor
from client import call, ROOT
from verify_fixture import Browser


def main():
    state=ROOT/'work'/('interactive-recovery-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
    scoped=os.environ.get('WORKFLOW_TEST_SCOPED_COOKIES')=='1'
    binary=os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/workflow-interactive-recovery'))
    output=ROOT/'outputs'/('scoped-interactive-checks.json' if scoped else 'interactive-recovery-checks.json')
    service_args=[];environment_options={}
    if os.environ.get('WORKFLOW_TEST_SPACES_HOME'):
        cua=pathlib.Path(os.environ['WORKFLOW_KEYVAULT_CUA']).resolve()
        service_args=['--browser-spaces-cua',str(cua),'--browser-spaces-runtime',str(cua.with_name('cua-spacesd')),'--browser-spaces-home',os.environ['WORKFLOW_TEST_SPACES_HOME']]
        environment_options={'browser_runtime':'spaces'}
    account_options={'credential_mode':'scoped-cookie','cookie_policy':{'cookies':[{'name':'fixture_session','domain':'127.0.0.1','path':'/'}],'identity_claim':['identity'],'lifetime_seconds':600}} if scoped else {}
    agent_token=secrets.token_hex(32);(state/'principals.json').write_text(json.dumps({agent_token:'ui-agent'}));os.chmod(state/'principals.json',0o600)
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};log=(state/'service.log').open('w')
    process=subprocess.Popen([str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')]+service_args,stdout=log,stderr=log)
    active=[];report={'status':'running','credential_mode':'scoped-cookie' if scoped else 'default-cookie','browser_runtime':environment_options.get('browser_runtime','direct'),'state_directory':str(state),'scope':'controlled loopback identity; read-only interactive jobs; no production credentials'}
    try:
        os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
        for _ in range(100):
            try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');break
            except Exception:time.sleep(.1)
        else:raise RuntimeError('Private service unavailable')
        owner=os.environ['WORKFLOW_TOKEN']
        def agent(op,**args):
            os.environ['WORKFLOW_TOKEN']=agent_token
            try:return call(op,**args)
            finally:os.environ['WORKFLOW_TOKEN']=owner
        def denied(fn,fragment):
            try:fn()
            except RuntimeError as e:assert fragment in str(e),str(e);return True
            raise AssertionError('Expected refusal: '+fragment)
        def wait_job(j):
            deadline=time.monotonic()+90
            while time.monotonic()<deadline:
                j=call('job.get',account_id='ui',job_id=j['id'])
                if j['state'] not in ['queued','running']:return j
                time.sleep(.15)
            raise AssertionError('Job did not settle')
        def wait_capture(run):
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                r=call('capture.get',account_id='ui',run_id=run)
                if r['state'] not in ['starting','running','stopping']:
                    assert not r.get('cleanup_error'),r
                    return r
                time.sleep(.15)
            raise AssertionError('Browser cleanup did not settle')
        def browser(account,run=None):
            b=Browser(account,run);active.append(b);return b
        ops=['browser.navigate','browser.snapshot','browser.type','browser.click']
        policy=dict(read_only_assurance=True,read_page=True,pages={'catalog':'http://127.0.0.1:7320/private'},controls={'query':dict(page='catalog',role='textbox',name='Search products',action='type'),'search':dict(page='catalog',role='button',name='Search',action='click')},max_calls=32,max_text_bytes=200)
        call('environment.put',**environment_options,id='env',kind='browser',profile='ui-recovery-'+uuid.uuid4().hex[:10],origins=['http://127.0.0.1:7320'],interactive_policy=policy)
        grants={'ui-agent':['workflow.create','workflow.build','workflow.get','workflow.validate','workflow.run','job.get','job.takeover','job.continue','capture.action','evidence.artifact']}
        call('account.put',**account_options,id='ui',environment_id='env',principals=['ui-agent'],grants=grants,interactive_operations={'ui-agent':ops},expected_identity='fixture-alice',identity_url='http://127.0.0.1:7320/api/whoami',sign_in_url='http://127.0.0.1:7320/private')
        print('Discovering and validating authenticated interactive catalog',flush=True)
        b=browser('ui');b.navigate('/private');b.click('Sign in as fixture-alice');b.handoff();discovery=b.search('blue');b.stop()
        source=(ROOT/'examples/interactivecatalog/workflow.go').read_text().replace('call("browser.navigate",', 'if input.Query == "red" { time.Sleep(6 * time.Second) }; call("browser.navigate",',1)
        v=agent('workflow.create',account_id='ui',name='private-catalog',mode='interactive',transport='cua',requires_auth=True,operations=ops,read_only=True,timeout_seconds=35,allowed_origins=[],evidence=[discovery['outcome_evidence']],source=source)
        v=agent('workflow.build',account_id='ui',version_id=v['id'])
        b=browser('ui');b.navigate('/private');b.handoff()
        cases=[{k:v for k,v in b.search(q).items() if k!='click_action'} for q in ['green','absent']]
        v=agent('workflow.validate',account_id='ui',version_id=v['id'],cases=cases);assert v['validated'];b.stop();report['validation']=v['validation'];report['version_id']=v['id']
        routine=wait_job(agent('workflow.run',account_id='ui',version_id=v['id'],input={'query':'notebook'}));assert routine['state']=='completed' and routine['result']['output']['total_stock']==11,routine
        report['routine_authenticated_job']=routine
        # Separate Cua fixture operator revokes server sessions during the saved
        # program's bounded test-only delay; this is not a saved Go capability.
        call('environment.put',id='fixture-control',kind='browser',origins=['http://127.0.0.1:7320'])
        call('account.put',id='fixture-control',environment_id='fixture-control')
        control=browser('fixture-control');control.navigate()
        print('Expiring authentication during a running Go process',flush=True)
        j=agent('workflow.run',account_id='ui',version_id=v['id'],input={'query':'red'})
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            current=call('job.get',account_id='ui',job_id=j['id'])
            if current.get('capture_run_id'):
                record=call('capture.get',account_id='ui',run_id=current['capture_run_id'])
                if record['state']=='running':break
            time.sleep(.05)
        else:raise AssertionError('Job browser did not start')
        time.sleep(1);expiry=control.expire();j=wait_job(j)
        assert j['state']=='needs-sign-in' and j['interactive_recovery'] and j.get('result',{}).get('interactive',{}).get('failed'),j
        original=call('capture.get',account_id='ui',run_id=j['capture_run_id']);assert original['state']=='running'
        report['mid_run_expiry']={'job':j,'capture':original,'expiry_evidence':expiry}
        report['agent_control_rejected']=denied(lambda:agent('capture.action',account_id='ui',run_id=j['capture_run_id'],tool='get_browser_state',arguments={}), 'reserved')
        report['concurrent_job_rejected']=denied(lambda:agent('workflow.run',account_id='ui',version_id=v['id'],input={'query':'blue'}),'busy')
        takeover=agent('job.takeover',account_id='ui',job_id=j['id']);assert takeover['run_id']==j['capture_run_id'] and takeover['same_browser']
        b=browser('ui',j['capture_run_id']);b.click('Sign in as fixture-bob')
        report['wrong_identity_rejected']=denied(lambda:agent('job.continue',account_id='ui',job_id=j['id']),'wrong active account')
        wrong=call('job.get',account_id='ui',job_id=j['id']);assert wrong['state']=='needs-sign-in' and wrong['recovery_attempts']==1
        b.click('Sign in as fixture-alice')
        print('Resuming the same job in the same Cua process after identity verification',flush=True)
        resumed=wait_job(agent('job.continue',account_id='ui',job_id=j['id']));assert resumed['id']==j['id'] and resumed['capture_run_id']==j['capture_run_id'] and resumed['state']=='completed',resumed
        completed=wait_capture(j['capture_run_id']);assert completed['process_id']==original['process_id'] and completed['state']=='completed',completed
        b.stopped=True;report['resumed_job']=resumed;report['resumed_capture']=completed
        print('Checking exhausted recovery attempts and paused-job cancellation',flush=True)
        control.expire()
        limited=wait_job(agent('workflow.run',account_id='ui',version_id=v['id'],input={'query':'blue'}));assert limited['state']=='needs-sign-in'
        for _ in range(3):denied(lambda:agent('job.continue',account_id='ui',job_id=limited['id']),'needs-sign-in')
        limited=call('job.get',account_id='ui',job_id=limited['id']);assert limited['state']=='failed' and limited['recovery_attempts']==3
        report['exhausted']={'job':limited,'capture':wait_capture(limited['capture_run_id'])}
        canceled=wait_job(agent('workflow.run',account_id='ui',version_id=v['id'],input={'query':'blue'}));assert canceled['state']=='needs-sign-in'
        canceled_id=canceled['id']
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda _:call('job.cancel',account_id='ui',job_id=canceled_id),range(2)))
        assert all(j['state']=='canceled' for j in results);canceled=results[0];report['duplicate_cancel_joined']=True
        report['canceled']={'job':canceled,'capture':wait_capture(canceled['capture_run_id'])}
        paused=wait_job(agent('workflow.run',account_id='ui',version_id=v['id'],input={'query':'blue'}));assert paused['state']=='needs-sign-in'
        call('account.revoke',account_id='ui',principal='ui-agent')
        revoked=call('job.get',account_id='ui',job_id=paused['id']);assert revoked['state']=='canceled'
        report['revoked']={'job':revoked,'capture':wait_capture(paused['capture_run_id'])}
        control.stop();report['status']='passed'
    finally:
        for b in active:
            try:b.stop()
            except Exception:pass
        process.terminate()
        try:process.wait(timeout=45)
        except subprocess.TimeoutExpired:process.kill();process.wait();report['forced_shutdown']=True
        log.close()
        for k,v in saved.items():
            if v is None:os.environ.pop(k,None)
            else:os.environ[k]=v
        if report['status']!='passed' or report.get('forced_shutdown'):report['status']='failed'
        output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'status':report['status'],'report':str(output)}),flush=True)

if __name__=='__main__':main()
