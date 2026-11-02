#!/usr/bin/env python3
"""Real Cua discovery and product execution of previously agent-authored Go.
Private service and controlled AppKit fixture; shared daemon/app are preserved.
"""
import argparse,datetime,hashlib,json,os,pathlib,secrets,socket,subprocess,time,uuid
from client import ROOT,call

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--logs',action='store_true',help='Use the separate instrumented fixture and opt-in OSLog collector');parser.add_argument("--text-outcomes",action="store_true",help="Use ordinary static text fields instead of displayed JSON");parser.add_argument("--discover-only",action="store_true",help="Record one real UI discovery without compiling or running Go");parser.add_argument("--processes",action="store_true",help="Use the separate catalog helper-process fixture and opt-in process collector");args=parser.parse_args();assert sum([args.logs,args.text_outcomes,args.processes])<=1
 prefix='native-processes' if args.processes else ('macos-text-discovery' if args.discover_only else 'macos-text-go') if args.text_outcomes else 'macos-log-go' if args.logs else 'macos-go'
 state=ROOT/'work'/('macos-go-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 agent,limited=[secrets.token_hex(32) for _ in range(2)]
 (state/'principals.json').write_text(json.dumps({agent:'agent',limited:'limited'}));(state/'principals.json').chmod(0o600)
 with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';binary=os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/workflow-macos-go'))
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 report={'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),'state_directory':str(state),'controlled_fixture':True,'macos_logs':args.logs,'host_processes':args.processes,'text_outcomes':args.text_outcomes,'scope':'macOS Cua interactive operation, not native business API; sandboxed agent-authored Go','source':'none; UI discovery only' if args.discover_only else 'examples/macostext/workflow.go' if args.text_outcomes else 'examples/macos/workflow.go previously authored from actual native discovery','binary_sha256':hashlib.sha256(pathlib.Path(binary).read_bytes()).hexdigest(),'status':'running','checks':{}}
 checks=report['checks'];log=(state/'service.log').open('w');process=None;run=None
 def launch():
  nonlocal process
  process=subprocess.Popen([binary,'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--native-socket',str(pathlib.Path.home()/'Library/Caches/cua-driver/cua-driver.sock')],stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:
    if process.poll() is not None:raise RuntimeError('private service exited')
    time.sleep(.1)
  raise RuntimeError('service not ready')
 def api(op,**args):return call(op,account_id='native',**args)
 def refused(op,**args):
  try:api(op,**args)
  except RuntimeError:return True
  raise AssertionError('unexpected admission '+op)
 def act(tool,**args):return api('capture.action',run_id=run,tool=tool,arguments=args)
 def snap():
  for _ in range(5):
   r=act('desktop_snapshot')
   if not r['result']['truncated']:return r
  raise AssertionError('five native snapshots remained truncated')
 def lookup(q):
  nonlocal run
  start=api('capture.start');run=start['run_id'];binding=start['binding']
  for label,verb in [('Search products','set_value'),('Lookup','press')]:
   s=snap();node=next(n for n in s['result']['nodes'] if n.get('label')==label)
   action_args={'snapshot_id':s['result']['snapshot_id'],'ref':node['element_token'],'action':verb}
   if verb=='set_value':action_args['value']=q
   delivery=act('desktop_act',**action_args)
   if verb=='press':assert delivery['result']['dispatched'] and not delivery['result']['outcome_verified']
  if args.processes:time.sleep(1.1) # Observe at least one independent process-sampling interval.
  observed=snap()
  if args.text_outcomes:
   report['last_observed_fixture_nodes']=observed['result']['nodes']
   def field(label):
    found=[n for n in observed['result']['nodes'] if n.get('label')==label and n.get('role')=='AXStaticText'];assert len(found)==1
    return found[0]['value']
   value={'query':field('Matched query'),'item_count':int(field('Matching products')),'total_stock':int(field('Total stock'))}
  else:value=json.loads(next(n['value'] for n in observed['result']['nodes'] if n.get('label')=='Result'))
  assert value['query']==q
  ended=api('capture.stop',run_id=run);assert ended['state']=='completed' and not ended.get('cleanup_error');run=None
  return {'input':{'query':q},'expected':value,'outcome_evidence':observed['evidence_ref']},binding
 def waitjob(job):
  for _ in range(1200):
   j=api('job.get',job_id=job['id'])
   if j['state'] in ['completed','failed','canceled']:return j
   time.sleep(.05)
  raise RuntimeError('job remains live beyond bounded observation')
 def running(job):
  for _ in range(800):
   j=api('job.get',job_id=job['id'])
   if j.get('capture_run_id'):
    capture=api('capture.get',run_id=j['capture_run_id'])
    if capture['state']=='running':return j
   assert j['state'] not in ['completed','failed','canceled'],j
   time.sleep(.025)
  raise RuntimeError('no running capture observed')
 def drained(job):
  capture=api('capture.get',run_id=job['capture_run_id'])
  assert capture['state'] in ['completed','interrupted'] and not capture.get('cleanup_error'),capture
  private=json.loads((state/'state.json').read_text());assert private['macos_checkpoints'][job['capture_run_id']]['phase']=='closed'
 try:
  launch();owner=os.environ['WORKFLOW_TOKEN']
  policy={'operation':'macos.catalog.lookup','argument':'query','input':{'name':'Search products','role':'AXTextField'},'submit':{'name':'Lookup','role':'AXButton'},'outcome':{'name':'Result','role':'AXStaticText'},'outcome_argument':'query','max_input_bytes':200,'max_calls':1,'read_only_assurance':'This controlled catalog button only filters static catalog data and updates its displayed result.'}
  if args.text_outcomes:
   policy.pop('outcome');policy['outcome_fields']={key:{'name':name,'role':'AXStaticText','type':typ} for key,name,typ in [('query','Matched query','text'),('item_count','Matching products','integer'),('total_stock','Total stock','integer')]}
  call('environment.put',id='desktop',kind='macos-native',macos={'bundle_id':'org.workflow.NativeProcessFixture' if args.processes else 'org.workflow.NativeTextFixture' if args.text_outcomes else 'org.workflow.NativeLogFixture' if args.logs else 'org.workflow.NativeFixture','window_title':'Workflow Native Catalog'},macos_policy=policy,macos_logs=args.logs,host_processes=args.processes)
  grants=['workflow.create','workflow.get','workflow.build','workflow.validate','workflow.run','job.get','job.cancel','schedule.create','schedule.get','evidence.artifact']
  call('account.put',id='native',environment_id='desktop',principals=['agent','limited'],grants={'agent':grants,'limited':['workflow.run','workflow.validate','workflow.create','workflow.get']},interactive_operations={'agent':[policy['operation']],'limited':[policy['operation']]})
  discovery,binding=lookup('blue');report['discovery']=discovery;report['binding']=binding
  if args.processes:
   from verify_processes import rows
   discovery_run=discovery['outcome_evidence'].split('/')[0]
   pe=[e for e in rows('native',discovery_run) if e['kind'].startswith('host.process.')]
   root=binding['pid'];children={e['process_id'] for e in pe if e['process_id']!=root}
   assert len(children)==1,pe
   helper=next(iter(children));assert subprocess.check_output(['ps','-p',str(helper),'-o','ppid='],text=True).strip()==str(root)
   assert all(e['data']['root_identity']==binding['process_identity'] and e['data']['root_pid']==root for e in pe)
   assert all(e['data']['parent_identity']==binding['process_identity'] for e in pe if e['process_id']==helper)
   assert all(link['status']=='inferred' for e in pe for link in e.get('links',[]))
   assert any(e.get('links') for e in pe)
   capture=api('capture.get',run_id=discovery_run);assert capture['coverage']['modules']['macos-process-tree']=='enabled'
   report['process_evidence']={'root_pid':root,'helper_pid':helper,'events':pe,'scope':'sampled current-user parentage and inferred Cua timing only; private pipe contents are not captured'}
   checks['native_helper_parent_epoch_and_timing']=True
   filtered=rows('native',discovery_run,process_id=helper);assert filtered and all(e['process_id']==helper for e in filtered)
   checks['process_filter']=True
   # Observe the helper disappear after one deliberate UI stop, preserving the app.
   run=api('capture.start')['run_id'];snapshot=snap();node=next(n for n in snapshot['result']['nodes'] if n.get('label')=='Stop helper')
   act('desktop_act',snapshot_id=snapshot['result']['snapshot_id'],ref=node['element_token'],action='press')
   time.sleep(1.2);snap();helper_stop=api('capture.stop',run_id=run);stopped_run=run;run=None
   absent=rows('native',stopped_run,kind='host.process.absent',process_id=helper);assert absent and all(e['data']['parent_identity']==binding['process_identity'] for e in absent)
   assert helper_stop['coverage']['modules']['macos-process-tree']=='enabled'
   checks['helper_absence_retains_parent_epoch']=True
   call('environment.put',id='off-desktop',kind='macos-native',macos={'bundle_id':'com.apple.TextEdit','window_title':'Toolify Read Check.txt'})
   call('account.put',id='off',environment_id='off-desktop',principals=[])
   offrun=call('capture.start',account_id='off')['run_id']
   try:call('capture.action',account_id='off',run_id=offrun,tool='desktop_snapshot',arguments={})
   finally:off=call('capture.stop',account_id='off',run_id=offrun)
   assert off['coverage']['modules']['macos-process-tree']=='disabled' and not rows('off',offrun,kind='host.process.sample')
   assert rows('off',discovery_run)==[]
   os.environ['WORKFLOW_TOKEN']=limited;checks['process_evidence_requires_grant']=refused('evidence.search',run_id=discovery_run)
   os.environ['WORKFLOW_TOKEN']=owner;checks['opt_out_and_account_isolation']=True
   request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'evidence_search','arguments':{'account_id':'native','run_id':discovery_run,'process_id':helper}}}
   mcp=json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True).stdout)['result'];assert not mcp.get('isError')
   assert json.loads(mcp['content'][0]['text'])['events']==filtered;checks['mcp_process_evidence']=True
   trace=ROOT/'outputs'/('native-process-trace-'+state.name)
   subprocess.run([str(ROOT/'work/venv/bin/python'),'integrations/bench_export.py','--run',discovery_run,'--account','native','--output',str(trace),'--url',endpoint,'--token-file',str(state/'owner.token')],capture_output=True,text=True,check=True)
   from datasets import load_from_disk
   restored=[json.loads(row['data_json']) for row in load_from_disk(trace)]
   assert [e for e in restored if e['kind'].startswith('host.process.')]==pe;checks['bench_process_roundtrip']=True;report['bench_trace']=str(trace)
  if args.discover_only:report['status']='observed';return
  spec={'name':'macos-catalog','mode':'interactive','transport':'cua','read_only':True,'timeout_seconds':60,'operations':[policy['operation']],'evidence':[discovery['outcome_evidence']],'source':(ROOT/('examples/macostext/workflow.go' if args.text_outcomes else 'examples/macos/workflow.go')).read_text()}
  checks['policy_binding_refused']=refused('workflow.create',**{**spec,'interactive_policy_sha256':'wrong'})
  checks['application_api_misclassification_refused']=refused('workflow.create',**{**spec,'mode':'application-api','transport':'native'})
  os.environ['WORKFLOW_TOKEN']=limited;checks['discovery_artifact_grant_required']=refused('workflow.create',**spec)
  os.environ['WORKFLOW_TOKEN']=agent;version=api('workflow.create',**spec);vid=version['id'];report['version_id']=vid;api('workflow.build',version_id=vid)
  os.environ['WORKFLOW_TOKEN']=owner;cases=[lookup(q)[0] for q in ['blue','red','missing-product']]
  os.environ['WORKFLOW_TOKEN']=limited;checks['validation_artifact_grant_required']=refused('workflow.validate',version_id=vid,cases=cases)
  os.environ['WORKFLOW_TOKEN']=agent
  checks['forged_outcome_refused']=refused('workflow.validate',version_id=vid,cases=[{**c,'expected':{'forged':True}} for c in cases])
  checks['discovery_as_validation_refused']=refused('workflow.validate',version_id=vid,cases=[discovery,cases[1]])
  checks['duplicate_input_refused']=refused('workflow.validate',version_id=vid,cases=[cases[0],cases[0]])
  checks['reused_outcome_capture_refused']=refused('workflow.validate',version_id=vid,cases=[cases[0],{**cases[1],'expected':cases[0]['expected'],'outcome_evidence':cases[0]['outcome_evidence']}])
  validated=api('workflow.validate',version_id=vid,cases=cases);assert validated['validated'],validated
  assert len(validated['validation'])==3 and all(c['match'] and c['interactive']['calls']=={policy['operation']:1} and len(c['interactive_evidence'])>=6 for c in validated['validation'])
  report['validation']=validated['validation'];checks['three_fresh_cua_go_comparisons']=True
  validation_runs={c['interactive_evidence'][0].split('/')[0] for c in validated['validation']};assert len(validation_runs)==3
  private=json.loads((state/'state.json').read_text());assert all(private['captures'][r]['state']=='completed' and private['macos_checkpoints'][r]['phase']=='closed' for r in validation_runs);checks['each_comparison_has_fresh_closed_session']=True
  process.terminate();process.wait(timeout=45);launch();owner=os.environ['WORKFLOW_TOKEN'];os.environ['WORKFLOW_TOKEN']=agent
  job=waitjob(api('workflow.run',version_id=vid,input={'query':'notebook'}));assert job['state']=='completed',job
  assert job['result']['output']['query']=='notebook' and job['result']['output']['total_stock']==10
  report['routine_job']=job;checks['held_out_query_after_restart']=True
  os.environ['WORKFLOW_TOKEN']=owner;drained(job);checks['job_capture_checkpoint_closed']=True
  if args.processes:
   assert rows('native',discovery_run,process_id=helper)==filtered
   live=rows('native',job['capture_run_id'],kind='host.process.sample');assert any(e['process_id']!=binding['pid'] for e in live)
   assert api('capture.get',run_id=job['capture_run_id'])['coverage']['modules']['macos-process-tree']=='enabled'
   checks['restart_evidence_and_saved_go_process_capture']=True

  if args.logs:
   logged=api('evidence.search',run_id=job['capture_run_id'],kind='macos.unified.log',limit=200)['events']
   payloads=[json.loads(api('evidence.artifact',event_ref=job['capture_run_id']+'/'+e['id'])['text']) for e in logged]
   assert any('lookup result query=notebook' in r.get('message','') for r in payloads),payloads
   checks['saved_go_lookup_log_observed']=True
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'workflow_run','arguments':{'account_id':'native','version_id':vid,'input':{'query':'pen'}}}}
  mcp=json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True).stdout)['result'];assert not mcp.get('isError'),mcp
  mcpjob=waitjob(json.loads(mcp['content'][0]['text']));assert mcpjob['state']=='completed' and mcpjob['result']['output']['total_stock']==12,mcpjob
  cli=json.loads(subprocess.run([binary,'call','--state',str(state),'--url',endpoint,'job.get'],input=json.dumps({'account_id':'native','job_id':mcpjob['id']}),capture_output=True,text=True,check=True).stdout);assert cli['result']['output']==mcpjob['result']['output'];checks['api_mcp_cli_execution']=True
  os.environ['WORKFLOW_TOKEN']=agent
  schedule=api('schedule.create',version_id=vid,input={'query':'red'},next=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=2)).isoformat(),interval_seconds=0)
  for _ in range(100):
   schedule=api('schedule.get',schedule_id=schedule['id'])
   if schedule.get('last_job'):break
   time.sleep(.1)
  assert schedule.get('last_job'),schedule
  scheduled=waitjob({'id':schedule['last_job']});assert scheduled['state']=='completed' and scheduled['result']['output']['total_stock']==3,scheduled;checks['scheduled_execution']=True
  os.environ['WORKFLOW_TOKEN']=owner
  bad=waitjob(api('workflow.run',version_id=vid,input={'query':'x'*201}));assert bad['state']=='failed',bad;drained(bad);checks['input_bound_enforced_and_drained']=True
  pending=running(api('workflow.run',version_id=vid,input={'query':'blue'}))
  checks['live_capture_reservation']=refused('capture.action',run_id=pending['capture_run_id'],tool='desktop_snapshot',arguments={})
  canceled=api('job.cancel',job_id=pending['id']);assert canceled['state']=='canceled';drained(pending);checks['live_cancel_drained']=True
  os.environ['WORKFLOW_TOKEN']=agent
  future=api('schedule.create',version_id=vid,input={'query':'red'},next=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat(),interval_seconds=0)
  accepted=api('workflow.run',version_id=vid,input={'query':'red'})
  os.environ['WORKFLOW_TOKEN']=owner;account=api('account.get')['account'];api('account.revoke',principal='agent',expected_revision=account['revision'])
  canceled=api('job.get',job_id=accepted['id']);assert canceled['state']=='canceled',canceled
  assert not api('schedule.get',schedule_id=future['id'])['enabled'];checks['revocation_canceled_job_and_schedule']=True
  os.environ['WORKFLOW_TOKEN']=agent;checks['revoked_execution_refused']=refused('workflow.run',version_id=vid,input={'query':'red'})
  os.environ['WORKFLOW_TOKEN']=owner;after,after_binding=lookup('blue');assert after_binding==binding;checks['shared_app_preserved_after_revocation']=True
  print('Native workflow checks passed; running browser/Go regression',flush=True)
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/('outputs/'+prefix+'-browser-regression.json'))],check=True)
  checks['browser_go_regression']=True;report['status']='passed'
 finally:
  if run:
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();api('capture.stop',run_id=run)
   except Exception as e:report['cleanup_error']=str(e)
  if process and process.poll() is None:
   process.terminate()
   try:process.wait(timeout=45)
   except subprocess.TimeoutExpired:process.kill();process.wait();report['forced_shutdown']=True
  log.close()
  if report['status'] not in ['passed','observed'] or report.get('forced_shutdown') or report.get('cleanup_error'):report['status']='failed'
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/('outputs/'+prefix+'-checks.json')).write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed',report.get('cleanup_error','verification or shutdown failed')
 print(json.dumps({'status':report.get('status'),'checks':len(checks),'report':'outputs/'+prefix+'-checks.json'}))
if __name__=='__main__':main()
