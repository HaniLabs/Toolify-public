#!/usr/bin/env python3
"""Actual Cua actions plus protected OSLogStore evidence on a separate fixture.
Requires setup_macos_fixture.py --logs; no permission/logging configuration changes.
"""
import datetime,json,os,pathlib,secrets,socket,subprocess,time,uuid
from client import ROOT,call

def main():
 state=ROOT/'work'/('macos-log-check-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 limited=secrets.token_hex(32);(state/'principals.json').write_text(json.dumps({limited:'limited'}));(state/'principals.json').chmod(0o600)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';binary=os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/workflow-macos-log'))
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 log=(state/'service.log').open('w');process=None;run=None
 report={'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),'state_directory':str(state),'fixture':'org.workflow.NativeLogFixture','checks':{},'scope':'actual Cua lookup; bounded OSLogStore snapshots; no causal or lossless claim'};checks=report['checks']
 def launch():
  nonlocal process
  process=subprocess.Popen([binary,'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--native-socket',str(pathlib.Path.home()/'Library/Caches/cua-driver/cua-driver.sock')],stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:
    if process.poll() is not None:raise RuntimeError('service exited')
    time.sleep(.1)
  raise RuntimeError('service not ready')
 def api(op,**args):return call(op,account_id='native',**args)
 def act(tool,**args):return api('capture.action',run_id=run,tool=tool,arguments=args)
 def snap():
  for _ in range(5):
   r=act('desktop_snapshot')
   if not r['result']['truncated']:return r
  raise AssertionError('five snapshots truncated')
 def lookup(q):
  for label,verb in [('Search products','set_value'),('Lookup','press')]:
   s=snap();node=next(n for n in s['result']['nodes'] if n.get('label')==label)
   args={'snapshot_id':s['result']['snapshot_id'],'ref':node['element_token'],'action':verb}
   if verb=='set_value':args['value']=q
   r=act('desktop_act',**args)
  s=snap();result=json.loads(next(n['value'] for n in s['result']['nodes'] if n.get('label')=='Result'));assert result['query']==q
  return r['action_id'],result
 def events():return api('evidence.search',run_id=run,limit=200)['events']
 def raws(rows):return {e['id']:json.loads(api('evidence.artifact',event_ref=run+'/'+e['id'])['text']) for e in rows if e['kind'].startswith('macos.unified.')}
 def mcp(op,args):
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':op.replace('.','_'),'arguments':args}}
  return json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True).stdout)['result']
 try:
  launch();owner=os.environ['WORKFLOW_TOKEN']
  assert call('capabilities')['macos_native']['unified_log_available']
  call('environment.put',id='desktop',kind='macos-native',macos={'bundle_id':'org.workflow.NativeLogFixture','window_title':'Workflow Native Catalog'},macos_logs=True)
  call('account.put',id='native',environment_id='desktop',principals=['limited'],grants={'limited':['evidence.search']})
  call('environment.put',id='other-env',kind='browser',origins=['http://127.0.0.1:7320']);call('account.put',id='other',environment_id='other-env')
  start=api('capture.start');run=start['run_id'];report['run_id']=run;report['binding']=start['binding']
  cases={}
  for q in ['blue','red']:
   action,outcome=lookup(q);cases[q]={'action_id':action,'outcome':outcome}
  deadline=time.monotonic()+15
  while time.monotonic()<deadline:
   rows=events();raw=raws(rows)
   if all(any('lookup result query='+q in r.get('message','') for r in raw.values()) for q in cases):break
   time.sleep(.5)
  else:raise AssertionError('controlled log messages missing')
  logs=[e for e in rows if e['kind'].startswith('macos.unified.')];assert logs
  fixture={k:r for k,r in raw.items() if r.get('subsystem')=='org.workflow.NativeLogFixture'}
  assert all(any('lookup result query='+q in r.get('message','') for r in fixture.values()) for q in cases)
  checks['changed_inputs_observed']=True
  for q,c in cases.items():
   matched=[e for e in logs if e['id'] in fixture and ('query='+q in fixture[e['id']].get('message',''))]
   assert any(any(l['action_id']==c['action_id'] and l['status']=='inferred' for l in e.get('links',[])) for e in matched),(q,matched)
  checks['source_time_links_inferred']=True
  signposts=[r for r in fixture.values() if r['kind']=='signpost'];pairs={}
  for r in signposts:pairs.setdefault(r['signpost_id'],set()).add(r['signpost_type'])
  assert sum(v=={1,2} for v in pairs.values())>=2,signposts
  checks['signpost_intervals_preserved']=True
  assert all(e['process_id']==start['binding']['pid'] and e['data']['process_identity']==start['binding']['process_identity'] and e['thread_id']>0 and e['clock']['uncertainty_ms']==-1 for e in logs)
  checks['exact_process_and_source_clock']=True
  activities=[e for e in logs if e['kind']=='macos.unified.activity'];assert activities
  assert all(e['data']['parent_activity_id']==raw[e['id']]['parent_activity_id'] for e in activities)
  checks['activity_parent_ids_preserved']=True
  report['event_counts']={k:sum(e['kind']==k for e in logs) for k in ['macos.unified.log','macos.unified.activity','macos.unified.signpost']}
  assert 'lookup result query=' not in json.dumps(rows);checks['metadata_has_no_log_text']=True
  before=len(fixture);time.sleep(2.5);again=raws(events());assert sum(r.get('subsystem')=='org.workflow.NativeLogFixture' for r in again.values())==before
  checks['repeated_snapshots_do_not_duplicate']=True
  ref=run+'/'+next(iter(fixture))
  os.environ['WORKFLOW_TOKEN']=limited
  assert api('evidence.search',run_id=run,kind='macos.unified.log',limit=100)['events']
  try:api('evidence.artifact',event_ref=ref)
  except RuntimeError:checks['artifact_grant_required']=True
  else:raise AssertionError('limited reader got raw log')
  os.environ['WORKFLOW_TOKEN']=owner
  try:call('evidence.artifact',account_id='other',event_ref=ref)
  except RuntimeError:checks['cross_account_raw_refused']=True
  else:raise AssertionError('foreign raw log allowed')
  assert not mcp('evidence.artifact',{'account_id':'native','event_ref':ref}).get('isError');checks['mcp_artifact']=True
  cli=json.loads(subprocess.run([binary,'call','--state',str(state),'--url',endpoint,'evidence.search'],input=json.dumps({'account_id':'native','run_id':run,'kind':'macos.unified.log','process_id':start['binding']['pid'],'limit':100}),text=True,capture_output=True,check=True).stdout)
  assert cli['events'];checks['cli_process_filter']=True
  stop=api('capture.stop',run_id=run);assert stop['state']=='completed',stop
  assert stop['coverage']['modules']['macos-unified-log'] in ('snapshot-polling','partial'),stop
  assert not any(k.endswith(('snapshot_failed','capture_budget_exhausted','snapshot_limit_observations')) and v for k,v in stop['coverage']['missing'].items()),stop
  checks['joined_shutdown']=True;report['coverage']=stop['coverage'];report['cases']=cases
  finished=run;run=None
  checkpoint=json.loads((state/'state.json').read_text())['macos_checkpoints'][finished];assert checkpoint['phase']=='closed'
  checks['native_checkpoint_closed']=True
  process.terminate();process.wait(timeout=30);launch()
  assert api('evidence.search',run_id=finished,kind='macos.unified.log',limit=100)['events'];assert api('evidence.artifact',event_ref=ref)['text'];checks['restart_persistence']=True
  export=subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'integrations/bench_export.py'),'--account','native','--run',finished,'--url',endpoint,'--token-file',str(state/'owner.token'),'--output',str(state/'bench')],capture_output=True,text=True,check=True,timeout=90)
  report['bench_export']=json.loads(export.stdout);checks['bench_export']=True
  from datasets import load_from_disk
  restored=[json.loads(r['data_json']) for r in load_from_disk(report['bench_export']['dataset']) if r['event_name'].startswith('macos.unified.')]
  original=api('evidence.search',run_id=finished,limit=200)['events'];original=[r for r in original if r['kind'].startswith('macos.unified.')]
  assert restored==original
  checks['bench_source_clock_links_and_ids_roundtrip']=True
  # Separate private service state for opt-out, so the immutable environment is respected.
  process.terminate();process.wait(timeout=30)
  state=ROOT/'work'/('macos-log-optout-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700);launch()
  call('environment.put',id='desktop',kind='macos-native',macos={'bundle_id':'org.workflow.NativeLogFixture','window_title':'Workflow Native Catalog'})
  call('account.put',id='native',environment_id='desktop');run=api('capture.start')['run_id'];lookup('pen');time.sleep(2.2)
  assert not [e for e in events() if e['kind'].startswith('macos.unified.')]
  stopped=api('capture.stop',run_id=run);run=None;assert stopped['coverage']['modules']['macos-unified-log']=='disabled';checks['opt_out']=True
  report['all_checks_passed']=True
 finally:
  os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip() if (state/'owner.token').exists() else ''
  if run:
   try:api('capture.stop',run_id=run)
   except Exception:pass
  if process is not None and process.poll() is None:process.terminate();process.wait(timeout=45)
  log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/macos-log-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps(report,indent=2))
if __name__=='__main__':main()
