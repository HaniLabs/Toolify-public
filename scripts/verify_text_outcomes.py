#!/usr/bin/env python3
"""Real Cua/Go validation of ordinary visible text and numeric outcomes."""
import json, os, socket, subprocess, time, uuid
from client import call, ROOT
from verify_fixture import Browser as FixtureBrowser

class Browser(FixtureBrowser):
    def __init__(self,account,run=None,list_mode=False):
        super().__init__(account,run)
        self.list_mode=list_mode
        self.port=7325 if list_mode else 7324
    def navigate(self):
        return self.action('browser_navigate',url=f'http://127.0.0.1:{self.port}/')
    def search(self,query):
        ref=next(r['ref'] for r in self.snap()['result']['refs'] if r['role']=='textbox' and r['name']=='Search products')
        self.action('browser_type',ref=ref,text=query,replace=True);self.click('Search')
        for _ in range(30):
            snap=self.snap();names=[r['name'] for r in snap['result']['content_refs'] if isinstance(r.get('name'),str) and r.get('frame')=='main' and r.get('visibility')=='in_viewport']
            if 'Query: '+query not in names:time.sleep(.1);continue
            values={}
            for key,prefix in [('query','Query: '),('matches','Matching products: '),('total_stock','Total stock: ')]:
                selected=[text[len(prefix):] for text in names if text.startswith(prefix)]
                if len(selected)!=1:raise AssertionError('Ambiguous fixture observation: '+key)
                values[key]=selected[0] if key=='query' else int(selected[0])
            if self.list_mode:
                values['names']=[text[len('Product: '):] for text in names if text.startswith('Product: ')]
                values['stocks']=[int(text[len('Available: '):]) for text in names if text.startswith('Available: ')]
                assert len(values['names'])==len(values['stocks'])==values['matches'],values
            assert not any(n.startswith('{') for n in names),'Fixture unexpectedly displays JSON'
            return dict(input={'query':query},expected=values,outcome_evidence=snap['evidence_ref'])
        raise AssertionError('Visible text result unavailable')

def main(list_mode=False):
    variant='list' if list_mode else 'text'
    origin='http://127.0.0.1:'+('7325' if list_mode else '7324')
    def expected(query,count,stock):
        value={'query':query,'matches':count,'total_stock':stock}
        if list_mode:
            names,stocks={'blue':(['Blue notebook','Blue pen'],[7,19]),'green':(['Green folder'],[12]),'notebook':(['Blue notebook','Black notebook'],[7,4]),'absent':([],[]),'extra':(['Unexpected'],[])}[query]
            value.update(names=names,stocks=stocks)
        return value
    state=ROOT/'work'/(variant+'-outcomes-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
    log=(state/'service.log').open('w');process=None;active=[]
    report={'list_outcomes':list_mode,'state_directory':str(state),'scope':'actual Cua ordinary-text outcomes; controlled catalog; macOS'}
    def start():
        p=subprocess.Popen([str(ROOT/('work/workflow-'+variant+'-outcomes')),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
        for _ in range(100):
            try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return p
            except Exception:
                if p.poll() is not None:raise RuntimeError('Service exited')
                time.sleep(.1)
        raise RuntimeError('Private service unavailable')
    def browser(run=None):
        b=Browser('text',run,list_mode=list_mode);active.append(b);return b
    def refused(fn,fragment):
        try:fn()
        except RuntimeError as e:assert fragment in str(e),str(e);return True
        raise AssertionError('Expected refusal: '+fragment)
    def wait_job(j):
        deadline=time.monotonic()+90
        while time.monotonic()<deadline:
            j=call('job.get',account_id='text',job_id=j['id'])
            if j['state'] not in ['queued','running']:return j
            time.sleep(.15)
        raise AssertionError('Job did not settle')
    try:
        process=start()
        ops=['browser.navigate','browser.snapshot','browser.type','browser.click']
        policy=dict(read_only_assurance=True,read_page=True,pages={'catalog':origin+'/'},controls={'query':dict(page='catalog',role='textbox',name='Search products',action='type'),'search':dict(page='catalog',role='button',name='Search',action='click')},max_calls=32,max_text_bytes=200,text_outcome={'page':'catalog','fields':{'query':{'prefix':'Query: ','type':'text'},'matches':{'prefix':'Matching products: ','type':'integer'},'total_stock':{'prefix':'Total stock: ','type':'integer'}}})
        if list_mode:
            policy['text_outcome']['fields'].update(names=dict(prefix='Product: ',type='text_list',count_field='matches',max_items=10),stocks=dict(prefix='Available: ',type='integer_list',count_field='matches',max_items=10))
        call('environment.put',id='text',kind='browser',origins=[origin],interactive_policy=policy,http_rules=[dict(id='catalog.lookup',url=origin+'/api/catalog',method='GET',network='loopback',read_only=True,auth=False,query={'q':dict(required=True,max_bytes=200)},max_calls=1,max_response_bytes=65536)])
        call('account.put',id='text',environment_id='text')
        print('Discovering ordinary text through Cua',flush=True)
        b=browser();b.navigate();discovery=b.search('blue');b.stop()
        assert discovery['expected']==expected('blue',2,26)
        source=(ROOT/('examples/'+variant+'catalog/workflow.go')).read_text()
        v=call('workflow.create',account_id='text',name='text-catalog',mode='interactive',transport='cua',operations=ops,read_only=True,timeout_seconds=30,allowed_origins=[],evidence=[discovery['outcome_evidence']],source=source)
        v=call('workflow.build',account_id='text',version_id=v['id'])
        print('Validating changed inputs from independent protected text observations',flush=True)
        b=browser();b.navigate();cases=[b.search(q) for q in (['green','absent','notebook'] if list_mode else ['green','absent'])]
        report['forged_numbers_rejected']=refused(lambda:call('workflow.validate',account_id='text',version_id=v['id'],cases=[dict(c,expected=dict(c['expected'],total_stock=999999)) for c in cases]),'protected visible')
        if list_mode:
            forged=[dict(c,expected=dict(c['expected'],names=list(reversed(c['expected']['names'])))) for c in cases]
            report['forged_list_order_rejected']=refused(lambda:call('workflow.validate',account_id='text',version_id=v['id'],cases=forged),'protected visible')
        v=call('workflow.validate',account_id='text',version_id=v['id'],cases=cases);assert v['validated'] and all(c['match'] for c in v['validation'])
        b.stop();report.update(discovery=discovery,validation=v['validation'],version_id=v['id'],policy_sha256=v['spec']['interactive_policy_sha256'])
        process.terminate();process.wait(timeout=45);process=start();report['service_restart']=True
        print('Validating HTTP-only Go from completed protected text capture after restart',flush=True)
        http_source=(ROOT/('examples/'+variant+'cataloghttp/workflow.go')).read_text()
        hv=call('workflow.create',account_id='text',name='text-catalog-http',mode='http',transport='broker',operations=['catalog.lookup'],read_only=True,timeout_seconds=5,allowed_origins=[origin],evidence=[discovery['outcome_evidence']],source=http_source)
        hv=call('workflow.build',account_id='text',version_id=hv['id'])
        report['http_forged_numbers_rejected']=refused(lambda:call('workflow.validate',account_id='text',version_id=hv['id'],cases=[dict(c,expected=dict(c['expected'],total_stock=999999)) for c in cases]),'successful browser observation')
        hv=call('workflow.validate',account_id='text',version_id=hv['id'],cases=cases);assert hv['validated'],hv
        hj=wait_job(call('workflow.run',account_id='text',version_id=hv['id'],input={'query':'notebook'}));assert hj['state']=='completed' and not hj.get('capture_run_id') and hj['result']['output']==expected('notebook',2,11),hj
        report['http_validation']=hv['validation'];report['http_routine']=hj

        print('Running persisted Go and refusing ambiguous final UI despite successful Go output',flush=True)
        j=wait_job(call('workflow.run',account_id='text',version_id=v['id'],input={'query':'notebook'}));assert j['state']=='completed' and j['result']['output']==expected('notebook',2,11),j
        report['routine']=j
        negative=wait_job(call('workflow.run',account_id='text',version_id=v['id'],input={'query':'extra' if list_mode else 'duplicate'}));assert negative['state']=='failed' and negative['result']['output']==(expected('extra',0,0) if list_mode else {'query':'duplicate','matches':0,'total_stock':0}) and 'fresh protected visible outcome' in negative['error'],negative
        report['ambiguous_ui_job']=negative
        print('Completing a natural-language task from current protected text evidence',flush=True)
        task=call('task.create',account_id='text',description='Look up green products and verify the visible product count and total stock.',expected=expected('green',1,12),max_actions=40)
        task=call('task.start',account_id='text',task_id=task['id']);b=browser(task['run_id']);b.navigate()
        wrong=b.search('red');report['wrong_task_result_rejected']=refused(lambda:call('task.complete',account_id='text',task_id=task['id'],outcome_evidence=wrong['outcome_evidence']),'not established')
        correct=b.search('green');b.snap()
        report['stale_task_snapshot_rejected']=refused(lambda:call('task.complete',account_id='text',task_id=task['id'],outcome_evidence=correct['outcome_evidence']),'not established')
        current=b.snap();task=call('task.complete',account_id='text',task_id=task['id'],outcome_evidence=current['evidence_ref']);assert task['state']=='completed',task;b.stopped=True
        report['task']=task
        report['captures']=[call('capture.get',account_id='text',run_id=run) for run in [discovery['outcome_evidence'].split('/')[0],cases[0]['outcome_evidence'].split('/')[0],j['capture_run_id'],negative['capture_run_id'],task['run_id']]]
        assert all(c['state']=='completed' and not c.get('cleanup_error') for c in report['captures']),report['captures']
        report['status']='passed'
    finally:
        for b in active:
            try:b.stop()
            except Exception:pass
        if process:
            process.terminate()
            try:process.wait(timeout=45)
            except subprocess.TimeoutExpired:process.kill();process.wait();report['forced_shutdown']=True
        log.close()
        for k,v in saved.items():
            if v is None:os.environ.pop(k,None)
            else:os.environ[k]=v
        (ROOT/('outputs/'+variant+'-outcome-checks.json')).write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'status':report['status'],'report':('outputs/'+variant+'-outcome-checks.json')}),flush=True)
if __name__=='__main__':main()
