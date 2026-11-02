#!/usr/bin/env python3
"""Real Cua WebSocket evidence and saved interactive Go verification.
The existing agent-authored catalog Go source is reused for matching semantic
controls and visible outcomes. There is no HTTP result endpoint or trace compiler.
"""
from client import next_evidence_after
import argparse,base64,collections,json,os,pathlib,socket,subprocess,time,urllib.request,uuid
from client import call,ROOT
from verify_fixture import Browser

def port():
 with socket.socket() as sock:
  sock.bind(('127.0.0.1',0));return sock.getsockname()[1]
def rows(account,run,**filters):
 result=[];after=0
 while True:
  response=call('evidence.search',account_id=account,run_id=run,after=after,limit=200,**filters)
  page=response['events']
  result.extend(page)
  next_after=next_evidence_after(response,after)
  if next_after is None:return result
  after=next_after
def wait_rows(account,run,kind,count,predicate=lambda e:True):
 for _ in range(100):
  found=[e for e in rows(account,run,kind=kind) if predicate(e)]
  if len(found)>=count:return found
  time.sleep(.1)
 raise AssertionError(('Missing observations',kind,count,found))
def wait_job(account,job):
 for _ in range(900):
  job=call('job.get',account_id=account,job_id=job['id'])
  if job['state'] not in ('queued','running'):return job
  time.sleep(.1)
 raise RuntimeError('Live job did not settle')
def main():
 parser=argparse.ArgumentParser();parser.add_argument('--binary',type=pathlib.Path,default=ROOT/'work/workflow-websocket');parser.add_argument('--fixture',type=pathlib.Path,default=ROOT/'work/websocket-fixture');parser.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/websocket-capture-checks.json');args=parser.parse_args()
 suffix=uuid.uuid4().hex[:10];state=ROOT/'work'/('websocket-'+suffix);state.mkdir(mode=0o700)
 fixture_port=port();origin=f'http://127.0.0.1:{fixture_port}';service_port=port();endpoint=f'http://127.0.0.1:{service_port}'
 fixture_log=(state/'fixture.log').open('w');fixture=subprocess.Popen([str(args.fixture),'--addr',f'127.0.0.1:{fixture_port}'],stdout=fixture_log,stderr=fixture_log)
 service_log=(state/'service.log').open('w');process=None;browser=None;old={k:os.environ.get(k) for k in ('WORKFLOW_URL','WORKFLOW_TOKEN')}
 def start_service():
  nonlocal process
  p=subprocess.Popen([str(args.binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{service_port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=service_log,stderr=service_log)
  process=p
  for _ in range(100):
   try:
    os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return p
   except Exception:time.sleep(.1)
  raise RuntimeError('Private service unavailable')
 try:
  os.environ['WORKFLOW_URL']=endpoint
  for _ in range(100):
   try:urllib.request.urlopen(origin,timeout=1).close();break
   except Exception:time.sleep(.1)
  else:raise RuntimeError('Fixture unavailable')
  process=start_service()
  policy={'read_only_assurance':True,'read_page':True,'pages':{'catalog':origin+'/'},'controls':{'query':{'page':'catalog','role':'textbox','name':'Search products','action':'type'},'search':{'page':'catalog','role':'button','name':'Search','action':'click'}},'max_calls':32,'max_text_bytes':200}
  call('environment.put',id='env',kind='browser',origins=[origin],collectors=['cdp-websocket','cdp-workers'],interactive_policy=policy)
  call('account.put',id='a',environment_id='env')
  browser=Browser('a');run=browser.run;browser.action('browser_navigate',url=origin+'/')
  wait_rows('a',run,'Target.observerReady',1,lambda e:e['data'].get('state')=='observing')
  browser.click('Connect worker')
  wait_rows('a',run,'Network.webSocketHandshakeResponseReceived',2,lambda e:e['data'].get('status')==101)
  observed=[browser.search(q) for q in ['blue','notebook']]
  received=wait_rows('a',run,'Network.webSocketFrameReceived',2,lambda e:e['data'].get('payload_json',{}).get('result',{}).get('query') in ['blue','notebook'])
  browser.click('Close connection');wait_rows('a',run,'Network.webSocketClosed',2)
  coverage=browser.stop();browser=None;events=rows('a',run)
  assert coverage['coverage']['modules']['cdp-websocket']=='enabled' and coverage['coverage']['modules']['cdp-network']=='disabled'
  assert not any(e['kind']=='Network.body' for e in events)
  assert 'fixture-private-' not in json.dumps(events)
  page_frames=[e for e in received if e['target_type']=='page'];assert len(page_frames)==2
  workers=[e for e in events if e['kind']=='Network.webSocketFrameReceived' and e.get('target_type')=='worker'];assert workers and all(e.get('session_id') for e in workers)
  handshake=next(e for e in events if e['kind']=='Network.webSocketHandshakeResponseReceived')
  try:call('evidence.artifact',account_id='a',event_ref=run+'/'+handshake['id'])
  except RuntimeError as error:assert 'category cannot be retrieved' in str(error)
  else:raise AssertionError('Handshake headers disclosed through artifact API')
  for e in page_frames:
   assert e['clock']['source']=='cdp-monotonic' and 'paired wall/monotonic' in e['clock']['basis']
   payload=e['data']['payload_json'];assert payload['token']=='[REDACTED]'
   raw=json.loads(call('evidence.artifact',account_id='a',event_ref=run+'/'+e['id'])['text']);assert json.loads(raw['params']['response']['payloadData'])['token']=='fixture-private-response'
  binary=next(e for e in events if e['kind']=='Network.webSocketFrameReceived' and e['data']['opcode']==2)
  raw=json.loads(call('evidence.artifact',account_id='a',event_ref=run+'/'+binary['id'])['text']);assert base64.b64decode(raw['params']['response']['payloadData'])==b'fixture-private-binary'
  assert binary['data']['payload_encoding']=='base64' and 'payload_json' not in binary['data']
  analysis=call('operations.discover',account_id='a',run_id=run);assert not analysis['candidates'] and not analysis['dependency_candidates'],analysis
  print('Cua observed page and worker WebSockets; protected originals and redaction verified',flush=True)
  refs=[run+'/'+e['id'] for e in page_frames]+[observed[0]['outcome_evidence']]
  version=call('workflow.create',account_id='a',name='websocket-catalog',description='Agent-authored interactive catalog workflow; result is delivered by WebSocket and verified in visible Cua output',mode='interactive',transport='cua',operations=['browser.navigate','browser.snapshot','browser.type','browser.click'],read_only=True,timeout_seconds=35,allowed_origins=[],evidence=refs,source=(ROOT/'examples/interactivecatalog/workflow.go').read_text())
  version=call('workflow.build',account_id='a',version_id=version['id'])
  browser=Browser('a');validation_run=browser.run;browser.action('browser_navigate',url=origin+'/')
  cases=[{k:v for k,v in browser.search(q).items() if k!='click_action'} for q in ['green','pen','absent']]
  version=call('workflow.validate',account_id='a',version_id=version['id'],cases=cases);assert version['validated'] and all(c['match'] for c in version['validation'])
  validation_coverage=browser.stop();browser=None
  call('environment.put',id='off-env',kind='browser',origins=[origin],collectors=['cdp-network'])
  call('account.put',id='other',environment_id='off-env')
  assert rows('other',run)==[]
  browser=Browser('other');off_run=browser.run;browser.action('browser_navigate',url=origin+'/');browser.search('blue');off_coverage=browser.stop();browser=None
  assert not any(e['kind'].startswith('Network.webSocket') for e in rows('other',off_run))
  assert off_coverage['coverage']['modules']['cdp-websocket']=='disabled'
  request_id=page_frames[0]['request_id'];request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'evidence_search','arguments':{'account_id':'a','run_id':run,'request_id':request_id,'target_id':page_frames[0]['target_id']}}}
  mcp=json.loads(subprocess.run([str(args.binary),'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True).stdout)['result'];assert not mcp.get('isError')
  mcp_rows=json.loads(mcp['content'][0]['text'])['events'];assert mcp_rows and all(e['request_id']==request_id and e['target_id']==page_frames[0]['target_id'] for e in mcp_rows)
  trace=ROOT/'outputs'/('websocket-capture-trace-'+suffix)
  bench=json.loads(subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'integrations/bench_export.py'),'--run',run,'--account','a','--output',str(trace),'--url',endpoint,'--token-file',str(state/'owner.token')],capture_output=True,text=True,check=True).stdout)
  from datasets import load_from_disk
  restored=[json.loads(row['data_json']) for row in load_from_disk(trace)]
  identity=lambda e:(e['id'],e.get('target_id'),e.get('session_id'),e.get('request_id'))
  assert [identity(e) for e in restored]==[identity(e) for e in events]
  process.terminate();process.wait(timeout=45);process=start_service()
  assert [identity(e) for e in rows('a',run)]==[identity(e) for e in events]
  job=wait_job('a',call('workflow.run',account_id='a',version_id=version['id'],input={'query':'notebook'}));assert job['state']=='completed' and job['result']['output']==observed[1]['expected'],job
  routine=call('capture.get',account_id='a',run_id=job['capture_run_id']);assert routine['state']=='completed' and not routine.get('cleanup_error')
  assert any(e['kind']=='Network.webSocketFrameReceived' for e in rows('a',job['capture_run_id']))
  report={'status':'passed','real_cua_browser':True,'controlled_read_only_fixture':True,'run_id':run,'event_counts':dict(collections.Counter(e['kind'] for e in events)),'coverage':coverage,'page_and_worker_observed':True,'payload_redaction_and_protected_originals':True,'handshake_artifact_access_refused':True,'http_candidates_not_fabricated':True,'mcp_request_target_filter':True,'account_isolation':True,'opt_out_coverage':off_coverage,'bench':bench,'bench_identity_roundtrip':True,'restart_identity_roundtrip':True,'version':version,'fresh_cases':cases,'validation_run':validation_run,'validation_coverage':validation_coverage,'routine_job':job,'routine_capture':routine,'private_state':str(state),'initial_probe':'Immediate worker socket creation preceded domain setup and was correctly unavailable; final fixture connects the worker through an explicit Cua action after observer readiness. No startup-completeness claim.', 'scope':'Controlled WebSocket catalog, saved interactive Go through Cua; no standalone WebSocket workflow transport, production authentication, application message correlation or message reassembly claim'}
  process.terminate();process.wait(timeout=45)
  assert 'DATA RACE' not in (state/'service.log').read_text();report['race_detector_reported_errors']=False
  args.output.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'status':'passed','report':str(args.output),'fresh_cases':len(cases),'routine_job':job['state'],'event_counts':report['event_counts']},indent=2))
 finally:
  if browser:
   try:browser.stop()
   except Exception:pass
  if process is not None and process.poll() is None:process.terminate();process.wait(timeout=45)
  fixture.terminate();fixture.wait(timeout=10);fixture_log.close();service_log.close()
  for k,v in old.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
if __name__=='__main__':main()
