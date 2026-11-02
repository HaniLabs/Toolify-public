#!/usr/bin/env python3
"""Real Cua discovery and product execution of previously agent-authored Go.
Private service and controlled AppKit fixture; shared daemon/app are preserved.
"""
import argparse,datetime,json,os,pathlib,secrets,socket,subprocess,time,uuid
from client import ROOT,call

def main():
 parser=argparse.ArgumentParser(description=__doc__);args=parser.parse_args()
 prefix='macos-appleevent-product'
 state=ROOT/'work'/('macos-appleevent-product-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 agent,limited,denied=[secrets.token_hex(32) for _ in range(3)]
 (state/'principals.json').write_text(json.dumps({agent:'agent',limited:'limited',denied:'denied'}));(state/'principals.json').chmod(0o600)
 with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';binary=os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/workflow-appleevent-product'))
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 report={'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),'state_directory':str(state),'controlled_fixture':True,'scope':'Declared Apple Event application API with fresh Cua UI comparison and sandboxed agent-authored Go','source':'examples/macosappleevents/workflow.go previously authored from actual API/Cua evidence','checks':{}}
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
 def lookup(q,probe=False):
  nonlocal run
  start=api('capture.start');run=start['run_id'];binding=start['binding']
  for label,verb in [('Search products','set_value'),('Lookup','press')]:
   s=snap();node=next(n for n in s['result']['nodes'] if n.get('label')==label)
   args={'snapshot_id':s['result']['snapshot_id'],'ref':node['element_token'],'action':verb}
   if verb=='set_value':args['value']=q
   delivery=act('desktop_act',**args)
   if verb=='press':assert delivery['result']['dispatched'] and not delivery['result']['outcome_verified']
  observed=snap();value=json.loads(next(n['value'] for n in observed['result']['nodes'] if n.get('label')=='Result'));assert value['query']==q
  api_ref=None
  if probe:
   os.environ['WORKFLOW_TOKEN']=denied;checks['native_operation_grant_required']=refused('macos.api.call',run_id=run,input={'query':q})
   os.environ['WORKFLOW_TOKEN']=limited;checks['probe_artifact_grant_required']=refused('macos.api.call',run_id=run,input={'query':q})
   os.environ['WORKFLOW_TOKEN']=owner
   proof=api('macos.api.call',run_id=run,input={'query':q});assert proof['result']==value,proof;api_ref=proof['evidence_ref']
   observed=snap();after=json.loads(next(n['value'] for n in observed['result']['nodes'] if n.get('label')=='Result'));assert after==value
   checks['declared_api_matches_independent_cua']=True
  ended=api('capture.stop',run_id=run);assert ended['state']=='completed' and not ended.get('cleanup_error');run=None
  return {'input':{'query':q},'expected':value,'outcome_evidence':observed['evidence_ref'],**({'api_ref':api_ref} if api_ref else {})},binding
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
  private=json.loads((state/'state.json').read_text());assert private['macos_checkpoints'][job['capture_run_id']]['phase']=='closed';assert private['captures'][job['capture_run_id']].get('appleevent_worker',{}).get('closed',True)
 try:
  launch();owner=os.environ['WORKFLOW_TOKEN']
  policy={'operation':'macos.catalog.lookup','argument':'query','method':{'event_class':'WFLW','event_id':'look','max_input_bytes':200,'max_reply_bytes':65536,'read_only_assurance':'This controlled Apple Event only searches a static catalog and does not modify the UI, files or catalog.'},'outcome':{'name':'Result','role':'AXStaticText'},'outcome_argument':'query'}
  call('environment.put',id='desktop',kind='macos-native',macos={'bundle_id':'org.workflow.NativeAppleEventFixture','window_title':'Workflow Native Catalog'},appleevent_policy=policy,native_operations=[policy['operation']])
  grants=['macos.api.call','workflow.resolve','workflow.create','workflow.get','workflow.build','workflow.validate','workflow.run','job.get','job.cancel','schedule.create','schedule.get','evidence.artifact']
  call('account.put',id='native',environment_id='desktop',principals=['agent','limited','denied'],grants={'agent':grants,'limited':['macos.api.call','workflow.run','workflow.validate','workflow.create','workflow.get'],'denied':['macos.api.call','workflow.create','evidence.artifact']},native_operations={'agent':[policy['operation']],'limited':[policy['operation']]})
  discovery,binding=lookup('blue',probe=True);report['discovery']=discovery;report['binding']=binding
  spec={'name':'macos-catalog','mode':'application-api','transport':'native','read_only':True,'timeout_seconds':20,'operations':[policy['operation']],'evidence':[discovery['outcome_evidence'],discovery['api_ref']],'source':(ROOT/'examples/macosappleevents/workflow.go').read_text()}
  checks['policy_binding_refused']=refused('workflow.create',**{**spec,'native_policy_sha256':'wrong'})
  checks['ui_api_misclassification_refused']=refused('workflow.create',**{**spec,'mode':'interactive','transport':'cua'})
  checks['ui_only_discovery_refused']=refused('workflow.create',**{**spec,'evidence':[discovery['outcome_evidence']]})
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
  assert len(validated['validation'])==3 and all(c['match'] and c['native']['calls']=={policy['operation']:1} and len(c['native_evidence'])==1 and c['native_outcome']=='macos.appleevent.json' for c in validated['validation'])
  report['validation']=validated['validation'];checks['three_fresh_cua_go_comparisons']=True
  validation_runs={c['native_evidence'][0].split('/')[0] for c in validated['validation']};assert len(validation_runs)==3
  private=json.loads((state/'state.json').read_text());assert all(private['captures'][r]['state']=='completed' and private['macos_checkpoints'][r]['phase']=='closed' and private['captures'][r]['appleevent_worker']['closed'] for r in validation_runs);checks['each_comparison_has_fresh_closed_session']=True
  os.environ['WORKFLOW_TOKEN']=owner;release=api('workflow.promote',version_id=vid,expected_revision=0);assert release['revision']==1;checks['owner_promotion']=True
  process.terminate();process.wait(timeout=45);launch();owner=os.environ['WORKFLOW_TOKEN'];os.environ['WORKFLOW_TOKEN']=agent
  job=waitjob(api('workflow.run',workflow_name='macos-catalog',input={'query':'notebook'}));assert job['state']=='completed',job
  assert job['result']['output']['query']=='notebook' and job['result']['output']['total_stock']==10
  report['routine_job']=job;checks['held_out_query_after_restart']=True
  os.environ['WORKFLOW_TOKEN']=owner;drained(job);checks['job_capture_checkpoint_closed']=True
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
  pending=running(api('workflow.run',version_id=vid,input={'query':'__workflow_slow_lookup__'}))
  for _ in range(100):
   capture=api('capture.get',run_id=pending['capture_run_id'])
   if capture.get('appleevent_worker') and not capture['appleevent_worker']['closed']:break
   time.sleep(.025)
  assert capture.get('appleevent_worker') and not capture['appleevent_worker']['closed'],capture
  time.sleep(.3) # allow the controlled seven-second handler to receive the call
  checks['live_api_reservation']=refused('macos.api.call',run_id=pending['capture_run_id'],input={'query':'blue'})
  checks['live_capture_reservation']=refused('capture.action',run_id=pending['capture_run_id'],tool='desktop_snapshot',arguments={})
  canceled=api('job.cancel',job_id=pending['id']);assert canceled['state']=='canceled';drained(pending);checks['live_cancel_drained']=True
  canceled_calls=api('evidence.search',run_id=pending['capture_run_id'],kind='macos.appleevent.operation',limit=100)['events'];assert len(canceled_calls)==1,canceled_calls
  canceled_receipt=json.loads(api('evidence.artifact',event_ref=pending['capture_run_id']+'/'+canceled_calls[0]['id'])['text'])['receipt'];assert canceled_receipt['worker_closed'] and not canceled_receipt['reply_verified'] and (canceled_receipt.get('dispatch_uncertain') or canceled_receipt['dispatch_attempted']),canceled_receipt
  report['canceled_call_receipt']=canceled_receipt;checks['cancellation_has_protected_uncertain_dispatch_receipt']=True
  time.sleep(8) # the target handler may outlive the worker; never retry it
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
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/('outputs/'+prefix+'-checks.json')).write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report.get('status'),'checks':len(checks),'report':'outputs/'+prefix+'-checks.json'}))
if __name__=='__main__':main()
