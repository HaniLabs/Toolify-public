#!/usr/bin/env python3
"""Public hybrid product lifecycle with real Cua, fixed HTTP reads and saved Go."""
import datetime, json, os, pathlib, secrets, socket, subprocess, sys, time, uuid
from concurrent.futures import ThreadPoolExecutor
from client import call, ROOT
from verify_fixture import Browser as FixtureBrowser
from linux_verification import linux_host

class Browser(FixtureBrowser):
    def navigate(self, path='/hybrid'):
        return self.action('browser_navigate',url='http://127.0.0.1:7323'+path)
    def expire(self):
        before={row['id'] for row in call('evidence.search',account_id=self.account,run_id=self.run,kind='Network.responseReceived',limit=500)['events']}
        self.click('Expire fixture session')
        for _ in range(30):
            rows=call('evidence.search',account_id=self.account,run_id=self.run,kind='Network.responseReceived',limit=500)['events']
            for row in rows:
                if row['data'].get('url')=='http://127.0.0.1:7323/fixture/expire' and row['data'].get('status')==204 and row['id'] not in before:
                    return row['run_id']+'/'+row['id']
            time.sleep(.1)
        # This is a fresh server response, not a claim of causal action attribution.
        raise RuntimeError('Current fixture expiry response not observed')



def main():
    state=ROOT/'work'/('hybrid-product-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
    scoped=os.environ.get('WORKFLOW_TEST_SCOPED_COOKIES')=='1'
    binary=os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/workflow-hybrid-product'))
    output=pathlib.Path(os.environ.get('WORKFLOW_TEST_OUTPUT',str(ROOT/'outputs'/('scoped-hybrid-checks.json' if scoped else 'hybrid-product-checks.json'))))
    service_args=[];environment_options={}
    input_route=os.environ.get('WORKFLOW_TEST_INPUT_ROUTE')
    if input_route not in (None,'trusted','dom_event'):raise ValueError('Explicit supported click route required')
    if os.environ.get('WORKFLOW_TEST_SPACES_CONFIG'):
        cfg=json.loads(pathlib.Path(os.environ['WORKFLOW_TEST_SPACES_CONFIG']).read_text())
        service_args=['--browser-spaces-cua',cfg['CLI'],'--browser-spaces-runtime',cfg['Runtime']]
        if cfg.get('Home'):service_args += ['--browser-spaces-home',cfg['Home']]
        environment_options={'browser_runtime':'spaces'}
    elif os.environ.get('WORKFLOW_TEST_SPACES_HOME'):
        cua=pathlib.Path(os.environ['WORKFLOW_KEYVAULT_CUA']).resolve()
        service_args=['--browser-spaces-cua',str(cua),'--browser-spaces-runtime',str(cua.with_name('cua-spacesd')),'--browser-spaces-home',os.environ['WORKFLOW_TEST_SPACES_HOME']]
        environment_options={'browser_runtime':'spaces'}
    account_options={'credential_mode':'scoped-cookie','cookie_policy':{'cookies':[{'name':'fixture_session','domain':'127.0.0.1','path':'/'}],'identity_claim':['identity'],'lifetime_seconds':600}} if scoped else {}
    agent_token=secrets.token_hex(32);(state/'principals.json').write_text(json.dumps({agent_token:'ui-agent'}));os.chmod(state/'principals.json',0o600)
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};log=(state/'service.log').open('w')
    go=os.environ.get('WORKFLOW_LINUX_GO') if linux_host() else str(ROOT/'work/tools/go/bin/go')
    if not go:raise RuntimeError('WORKFLOW_LINUX_GO must name the configured Linux Go toolchain')
    process=subprocess.Popen([str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',go,'--cua',str(ROOT/'work/venv/bin/cua-driver')]+service_args,stdout=log,stderr=log)
    active=[];report={'status':'running','credential_mode':'scoped-cookie' if scoped else 'default-cookie','browser_runtime':environment_options.get('browser_runtime','direct'),'state_directory':str(state),'input_route':input_route or 'Cua default','host_platform':sys.platform,'scope':'controlled loopback hybrid Cua and fixed HTTP reads; no production credentials'}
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
            b=Browser(account,run,input_route=input_route);active.append(b);return b
        ops=['browser.navigate','browser.snapshot','browser.type','browser.click']
        policy=dict(read_only_assurance=True,read_page=True,pages={'catalog':'http://127.0.0.1:7323/hybrid'},controls={'query':dict(page='catalog',role='textbox',name='Search products',action='type'),'search':dict(page='catalog',role='button',name='Search',action='click')},max_calls=32,max_text_bytes=200)
        if input_route:policy['controls']['search']['input_route']=input_route
        call('environment.put',**environment_options,id='env',kind='browser',profile='ui-recovery-'+uuid.uuid4().hex[:10],origins=['http://127.0.0.1:7323'],interactive_policy=policy,http_rules=[dict(id='catalog.lookup',url='http://127.0.0.1:7323/private/prepared-catalog',method='GET',network='loopback',read_only=True,auth=True,query={'q':dict(required=True,max_bytes=200)},max_calls=2,max_response_bytes=65536)])
        grants={'ui-agent':['workflow.create','workflow.build','workflow.get','workflow.validate','workflow.run','job.get','job.takeover','job.continue','capture.action','evidence.artifact','schedule.create','schedule.get']}
        call('account.put',**account_options,id='ui',environment_id='env',principals=['ui-agent'],grants=grants,expected_identity='fixture-alice',identity_url='http://127.0.0.1:7323/api/whoami',sign_in_url='http://127.0.0.1:7323/hybrid')
        print('Discovering and validating authenticated hybrid catalog',flush=True)
        b=browser('ui');b.navigate();b.sign_in('fixture-alice');b.handoff();discovery=b.search('blue');b.stop()
        source=(ROOT/'examples/hybridcatalog/workflow.go').read_text().replace('call("browser.navigate",', 'if input.Query == "red" { time.Sleep(6 * time.Second) }; call("browser.navigate",',1)
        spec=dict(account_id='ui',name='private-catalog',mode='hybrid',transport='hybrid',requires_auth=True,operations=ops+['catalog.lookup'],read_only=True,timeout_seconds=35,allowed_origins=[],evidence=[discovery['outcome_evidence']],source=source)
        report['missing_ui_grant_rejected']=denied(lambda:agent('workflow.create',**spec),'not granted')
        call('account.access',account_id='ui',principals=['ui-agent'],grants=grants,interactive_operations={'ui-agent':ops})
        report['missing_http_grant_rejected']=denied(lambda:agent('workflow.create',**spec),'not granted')
        call('account.access',account_id='ui',principals=['ui-agent'],grants=grants,interactive_operations={'ui-agent':ops},http_operations={'ui-agent':['catalog.lookup']})
        report['foreign_policy_rejected']=denied(lambda:agent('workflow.create',**dict(spec,hybrid_policy_sha256='wrong')),'policy')
        v=agent('workflow.create',**spec)
        assert len(v['spec']['hybrid_policy_sha256'])==64
        report['unvalidated_run_rejected']=denied(lambda:agent('workflow.run',account_id='ui',version_id=v['id'],input={'query':'blue'}),'built and validated')
        v=agent('workflow.build',account_id='ui',version_id=v['id'])
        b=browser('ui');b.navigate();b.handoff()
        cases=[{k:v for k,v in b.search(q).items() if k!='click_action'} for q in ['green','absent']]
        report['forged_outcome_rejected']=denied(lambda:agent('workflow.validate',account_id='ui',version_id=v['id'],cases=[dict(c,expected={'forged':True}) for c in cases]),'protected visible JSON')
        # A separate agent-authored negative program attempts an unprepared HTTP
        # query. A successful UI read cannot conceal its upstream 409 failure.
        bad=agent('workflow.create',**dict(spec,name='unprepared-query',source=source.replace('map[string]string{"q": input.Query}', 'map[string]string{"q": "never-prepared"}')))
        bad=agent('workflow.build',account_id='ui',version_id=bad['id'])
        report['unprepared_http_validation_rejected']=denied(lambda:agent('workflow.validate',account_id='ui',version_id=bad['id'],cases=cases),'fresh UI comparison')
        bad=agent('workflow.get',account_id='ui',version_id=bad['id']);assert not bad['validated'] and bad['validation'][-1]['broker']['events'][-1]['status']==409,bad
        report['unprepared_version']=bad
        v=agent('workflow.validate',account_id='ui',version_id=v['id'],cases=cases);assert v['validated']
        assert all(c['match'] and sum(c['hybrid']['calls'].values())>=4 and c['broker']['calls']=={'catalog.lookup':1} and len(c['hybrid_evidence'])>=7 for c in v['validation']),v
        b.stop();report['validation']=v['validation'];report['version_id']=v['id'];report['policy_sha256']=v['spec']['hybrid_policy_sha256']
        routine=wait_job(agent('workflow.run',account_id='ui',version_id=v['id'],input={'query':'notebook'}));assert routine['state']=='completed' and routine['result']['output']['total_stock']==11,routine
        report['routine_authenticated_job']=routine
        delegated_env=dict(os.environ,WORKFLOW_TOKEN=agent_token)
        cli=subprocess.run([str(binary),'call','--url',os.environ['WORKFLOW_URL'],'job.get'],input=json.dumps({'account_id':'ui','job_id':routine['id']}),env=delegated_env,capture_output=True,text=True,check=True,timeout=20)
        cli_job=json.loads(cli.stdout);assert cli_job['id']==routine['id'] and cli_job['state']=='completed'
        report['delegated_cli_job_get']=True
        mcp_request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'job_get','arguments':{'account_id':'ui','job_id':routine['id']}}}
        mcp=subprocess.run([str(binary),'mcp','--url',os.environ['WORKFLOW_URL']],input=json.dumps(mcp_request)+'\n',env=delegated_env,capture_output=True,text=True,check=True,timeout=20)
        mcp_reply=json.loads(mcp.stdout)['result'];assert not mcp_reply.get('isError')
        mcp_job=json.loads(mcp_reply['content'][0]['text']);assert mcp_job['id']==routine['id'] and mcp_job['result']['output']==routine['result']['output']
        report['delegated_mcp_job_get']=True
        cli_run=subprocess.run([str(binary),'call','--url',os.environ['WORKFLOW_URL'],'workflow.run'],input=json.dumps({'account_id':'ui','version_id':v['id'],'input':{'query':'notebook'}}),env=delegated_env,capture_output=True,text=True,check=True,timeout=20)
        cli_job=wait_job(json.loads(cli_run.stdout));assert cli_job['state']=='completed' and cli_job['result']['output']==routine['result']['output']
        wait_capture(cli_job['capture_run_id']);report['delegated_cli_execution']=cli_job
        mcp_request['params']={'name':'workflow_run','arguments':{'account_id':'ui','version_id':v['id'],'input':{'query':'green'}}}
        mcp_run=subprocess.run([str(binary),'mcp','--url',os.environ['WORKFLOW_URL']],input=json.dumps(mcp_request)+'\n',env=delegated_env,capture_output=True,text=True,check=True,timeout=20)
        mcp_reply=json.loads(mcp_run.stdout)['result'];assert not mcp_reply.get('isError')
        mcp_job=wait_job(json.loads(mcp_reply['content'][0]['text']));assert mcp_job['state']=='completed' and mcp_job['result']['output']==cases[0]['expected']
        wait_capture(mcp_job['capture_run_id']);report['delegated_mcp_execution']=mcp_job
        # Separate Cua fixture operator revokes server sessions during the saved
        # program's bounded test-only delay; this is not a saved Go capability.
        call('environment.put',**environment_options,id='fixture-control',kind='browser',origins=['http://127.0.0.1:7323'])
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
        assert j['state']=='needs-sign-in' and j['interactive_recovery'] and j.get('result',{}).get('hybrid',{}).get('failed'),j
        original=call('capture.get',account_id='ui',run_id=j['capture_run_id']);assert original['state']=='running'
        report['mid_run_expiry']={'job':j,'capture':original,'expiry_evidence':expiry}
        report['agent_control_rejected']=denied(lambda:agent('capture.action',account_id='ui',run_id=j['capture_run_id'],tool='get_browser_state',arguments={}), 'reserved')
        report['concurrent_job_rejected']=denied(lambda:agent('workflow.run',account_id='ui',version_id=v['id'],input={'query':'blue'}),'busy')
        takeover=agent('job.takeover',account_id='ui',job_id=j['id']);assert takeover['run_id']==j['capture_run_id'] and takeover['same_browser']
        b=browser('ui',j['capture_run_id']);b.sign_in('fixture-bob')
        report['wrong_identity_rejected']=denied(lambda:agent('job.continue',account_id='ui',job_id=j['id']),'wrong active account')
        wrong=call('job.get',account_id='ui',job_id=j['id']);assert wrong['state']=='needs-sign-in' and wrong['recovery_attempts']==1
        b.sign_in('fixture-alice')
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
        print('Checking scheduled hybrid recovery and grant revocation',flush=True)
        next_time=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=2)).isoformat()
        schedule=agent('schedule.create',account_id='ui',version_id=v['id'],input={'query':'blue'},next=next_time,interval_seconds=60)
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            schedule=agent('schedule.get',account_id='ui',schedule_id=schedule['id'])
            if schedule.get('last_job'):break
            time.sleep(.1)
        else:raise AssertionError('Scheduled hybrid job did not dispatch')
        paused=wait_job({'id':schedule['last_job']});assert paused['state']=='needs-sign-in',paused
        call('account.revoke',account_id='ui',principal='ui-agent')
        revoked=call('job.get',account_id='ui',job_id=paused['id']);assert revoked['state']=='canceled'
        schedule=call('schedule.get',account_id='ui',schedule_id=schedule['id']);assert not schedule['enabled']
        report['revoked']={'job':revoked,'capture':wait_capture(paused['capture_run_id']),'schedule':schedule}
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
