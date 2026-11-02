#!/usr/bin/env python3
"""Real Cua worker capture, evidence isolation, Bench export and Go regression.
Runs a public read-only fixture and a private service, then stops both. The Go
source was previously agent-authored for the same two API operations; this is
regression/validation reuse, not automatic generation from worker traces.
"""
from client import next_evidence_after
import argparse,collections,importlib.util,json,os,pathlib,socket,subprocess,threading,time,urllib.error,urllib.request,uuid
from http.server import ThreadingHTTPServer
from client import call,ROOT
from verify_fixture import Browser,wait_job
spec=importlib.util.spec_from_file_location('lookup_fixture',ROOT/'examples/lookupchain/server.py');fixture_module=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture_module)
WORKER=b'''onmessage=async({data:q})=>{console.log(JSON.stringify({operation:'worker-search',query:q,password:'worker-private-password'}));const selection=await(await fetch('/api/select?q='+encodeURIComponent(q))).json();const result=await(await fetch('/api/result?selection_id='+encodeURIComponent(selection.selection_id))).json();postMessage(result)};'''
PARENT=b'''const children=[new Worker('/worker.js'),new Worker('/worker.js')];let turn=0;for(const w of children)w.onmessage=({data})=>postMessage(data);onmessage=({data})=>children[turn++%2].postMessage(data);'''
HTML=b'''<!doctype html><meta charset="utf-8"><title>Worker lookup fixture</title><style>body{font:20px system-ui;margin:45px}input,button{font:inherit;padding:10px}pre{background:#eef3f7;padding:20px;white-space:pre-wrap}</style><h1>Catalog lookup through dedicated workers</h1><label for="query">Search products</label><input id="query"><button id="search">Search</button><button id="stop">Stop workers</button><pre id="result">No result.</pre><script>
const workers=[new Worker('/parent.js')];let turn=0;for(const w of workers)w.onmessage=({data})=>document.getElementById('result').textContent=JSON.stringify(data,null,2);
const blobWorker=new Worker(URL.createObjectURL(new Blob(['onmessage=()=>postMessage("unused")'],{type:'text/javascript'})));
document.getElementById('search').onclick=()=>workers[turn++%workers.length].postMessage(document.getElementById('query').value);
document.getElementById('stop').onclick=()=>{workers.forEach(w=>w.terminate());blobWorker.terminate();document.getElementById('result').textContent='Workers stopped'};
</script>'''
class Fixture(fixture_module.Handler):
 def do_GET(self):
  if self.path=='/':return self.reply(200,HTML,'text/html')
  if self.path=='/parent.js':return self.reply(200,PARENT,'text/javascript')
  if self.path=='/worker.js':return self.reply(200,WORKER,'text/javascript')
  return super().do_GET()
def rows(account,run,**filters):
 result=[];after=0
 while True:
  response=call('evidence.search',account_id=account,run_id=run,after=after,limit=200,**filters)
  batch=response['events'];result+=batch
  next_after=next_evidence_after(response,after)
  if next_after is None:return result
  after=next_after
def wait_rows(account,run,kind,count,condition=lambda e:True):
 for _ in range(100):
  found=[e for e in rows(account,run,kind=kind) if condition(e)]
  if len(found)>=count:return found
  time.sleep(.05)
 raise RuntimeError(f'Missing {count} {kind} rows: {found}')
def main():
 p=argparse.ArgumentParser();p.add_argument('--binary',type=pathlib.Path,default=ROOT/'work/workflow-nested-workers');p.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/nested-worker-capture-checks.json');args=p.parse_args()
 suffix=uuid.uuid4().hex[:10];state=ROOT/'work'/('nested-worker-capture-'+suffix);state.mkdir()
 fixture=ThreadingHTTPServer(('127.0.0.1',0),Fixture);threading.Thread(target=fixture.serve_forever,daemon=True).start();origin=f'http://127.0.0.1:{fixture.server_port}'
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';log=open(state/'service.log','w');process=subprocess.Popen([str(args.binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
 old={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};browser=None
 try:
  for _ in range(100):
   try:os.environ['WORKFLOW_URL']=endpoint;os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');break
   except (FileNotFoundError,ConnectionError,urllib.error.URLError):time.sleep(.05)
  else:raise RuntimeError('service did not start')
  rules=[{'id':'catalog.select','url':origin+'/api/select','method':'GET','network':'loopback','auth':False,'read_only':True,'query':{'q':{'required':True,'max_bytes':100}},'max_calls':1,'max_response_bytes':4096},{'id':'catalog.result','url':origin+'/api/result','method':'GET','network':'loopback','auth':False,'read_only':True,'query':{'selection_id':{'required':True,'max_bytes':34,'pattern':'selection-[a-f0-9]{24}'}},'max_calls':1,'max_response_bytes':65536}]
  call('environment.put',id='env',kind='browser',origins=[origin],collectors=['cdp-network','cdp-console','cdp-resources','cdp-workers'],http_rules=rules)
  call('account.put',id='a',environment_id='env')
  def start():
   browser=Browser('a');browser.action('browser_navigate',url=origin+'/')
   all_ready=wait_rows('a',browser.run,'Target.observerReady',3,lambda e:e['data'].get('state')=='observing')
   ready=[e for e in all_ready if e['data'].get('depth')==2]
   assert len([e for e in all_ready if e['data'].get('depth')==1])==1,all_ready
   assert len({e['target_id'] for e in ready})==2 and len({e['session_id'] for e in ready})==2
   return browser,ready
  browser,ready=start();run=browser.run
  observed=[browser.search(q) for q in ['blue','notebook']]
  wait_rows('a',run,'Network.body',4,lambda e:e.get('target_type')=='worker' and 'body' in e['data'])
  browser.click('Stop workers');wait_rows('a',run,'Target.detachedFromTarget',1)
  coverage=browser.stop();browser=None
  targets=coverage['coverage']['targets'];assert len(targets)==3 and sorted(t['depth'] for t in targets)==[1,2,2],targets
  parent=next(t for t in targets if t['depth']==1)
  assert all(t['parent_target_id']==parent['target_id'] and t['parent_session_id']==parent['session_id'] for t in targets if t['depth']==2),targets
  assert all(t['state'] in ('detached','parent_detached') for t in targets),targets
  events=rows('a',run);kinds=collections.Counter(e['kind'] for e in events)
  assert 'worker-private-password' not in json.dumps(events)
  worker_ids={e['target_id'] for e in ready}
  for target in worker_ids:
   subset=rows('a',run,target_id=target)
   assert subset and all(e['target_id']==target for e in subset)
   for kind in ['Network.requestWillBeSent','Network.responseReceived','Network.body','Runtime.consoleAPICalled','Debugger.source']:
    assert any(e['kind']==kind for e in subset),(target,kind,kinds)
   source=next(e for e in subset if e['kind']=='Debugger.source' and e['data'].get('url')==origin+'/worker.js')
   assert call('evidence.artifact',account_id='a',event_ref=run+'/'+source['id'])['text'].encode()==WORKER
  omitted=[e for e in events if e['kind']=='Target.omitted' and 'blob/data' in e['data'].get('missing_reason','')]
  assert len(omitted)==1,'Excluded worker was repeatedly auto-attached'
  analysis=call('operations.discover',account_id='a',run_id=run);assert len(analysis['dependency_candidates'])==1,analysis
  dependency=analysis['dependency_candidates'][0];assert len(dependency['matches'])==2 and dependency['distinct_values']==2
  byref={e['run_id']+'/'+e['id']:e for e in events}
  for match in dependency['matches']:
   linked=[byref[value] for key,value in match.items() if key.endswith('_evidence')]
   assert len({(e.get('target_id'),e.get('session_id')) for e in linked})==1 and linked[0]['target_type']=='worker'
  refs=sorted({v for match in dependency['matches'] for k,v in match.items() if k.endswith('_evidence')})
  version=call('workflow.create',account_id='a',name='worker-catalog',description='Reuse agent-authored fresh lookup through the API observed in dedicated workers',mode='http',read_only=True,requires_auth=False,transport='broker',operations=['catalog.select','catalog.result'],timeout_seconds=10,source=(ROOT/'examples/lookupchain/workflow.go').read_text(),evidence=refs,allowed_origins=[origin]);version=call('workflow.build',account_id='a',version_id=version['id'])
  browser,_=start();validation_run=browser.run;cases=[browser.search(q) for q in ['green','pen','absent']];validation_coverage=browser.stop();browser=None
  version=call('workflow.validate',account_id='a',version_id=version['id'],cases=cases);assert version['validated']
  job=wait_job('a',call('workflow.run',account_id='a',version_id=version['id'],input={'query':'blue'}));assert job['state']=='completed' and job['result']['output']==observed[0]['expected'],job
  call('environment.put',id='off-env',kind='browser',origins=[origin],collectors=['cdp-network'])
  call('account.put',id='other',environment_id='off-env')
  assert rows('other',run,target_id=next(iter(worker_ids)))==[]
  browser=Browser('other');off_run=browser.run;browser.action('browser_navigate',url=origin+'/');browser.search('blue');off_coverage=browser.stop();browser=None
  off_events=rows('other',off_run);assert not any(e.get('target_type')=='worker' for e in off_events)
  assert off_coverage['coverage']['modules']['cdp-workers']=='disabled',off_coverage
  # Exercise the public MCP boundary, including target-scoped retrieval.
  target=next(iter(worker_ids));req={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'evidence_search','arguments':{'account_id':'a','run_id':run,'target_id':target}}}
  result=subprocess.run([str(args.binary),'mcp','--state',str(state),'--url',endpoint],input=json.dumps(req)+'\n',capture_output=True,text=True,check=True)
  mcp=json.loads(result.stdout)['result'];assert not mcp.get('isError',False)
  mcp_events=json.loads(mcp['content'][0]['text'])['events'];assert mcp_events and all(e['target_id']==target for e in mcp_events)
  trace=ROOT/'outputs'/('nested-worker-capture-trace-'+suffix)
  export=subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'integrations/bench_export.py'),'--run',run,'--account','a','--output',str(trace),'--url',endpoint,'--token-file',str(state/'owner.token')],capture_output=True,text=True,check=True)
  from datasets import load_from_disk
  restored=[json.loads(row['data_json']) for row in load_from_disk(trace)]
  identity=lambda e:(e['id'],e.get('target_id'),e.get('session_id'),e.get('request_id'))
  assert [identity(e) for e in restored]==[identity(e) for e in events]
  report={'bench_target_identity_roundtrip':True,'real_cua_browser':True,'controlled_read_only_fixture':True,'run_id':run,'worker_target_ids':sorted(worker_ids),'event_counts':dict(kinds),'coverage':coverage,'analysis':analysis,'source_bytes_verified':True,'redaction_verified':True,'target_query_and_account_isolation':True,'mcp_target_query':True,'opt_out_run':off_run,'opt_out_coverage':off_coverage,'version':version,'fresh_worker_validation_cases':cases,'validation_run':validation_run,'validation_coverage':validation_coverage,'execution':job,'bench':json.loads(export.stdout),'private_state':str(state),'parent_lineage_verified':True,'verifier_correction':'Initial fixture retained modulo-two page dispatch after switching to one parent worker; second query targeted an absent worker. Fixture now dispatches by the actual parent count.','scope':'Two nested dedicated workers below one parent, controlled public read-only APIs; no shared/service workers, renderer PIDs, native collectors or production authentication claim'}
  assert 'DATA RACE' not in (state/'service.log').read_text()
  report['race_detector_reported_errors']=False
  args.output.write_text(json.dumps(report,indent=2));print(json.dumps({'report':str(args.output),'workers':len(worker_ids),'dependency_matches':len(dependency['matches']),'fresh_cases':len(cases),'execution':job['state'],'event_counts':dict(kinds)},indent=2))
 finally:
  if browser is not None:
   try:browser.stop()
   except Exception:pass
  if process.poll() is None:process.terminate();process.wait(timeout=30)
  fixture.shutdown();fixture.server_close();log.close()
  assert 'DATA RACE' not in (state/'service.log').read_text(), 'Race detected during capture/service shutdown'
  for k,v in old.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
if __name__=='__main__':main()
