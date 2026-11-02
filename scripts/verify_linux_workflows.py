#!/usr/bin/env python3
"""Real Cua Linux accessibility -> agent-authored Go, API/MCP/CLI verifier.
First authoring run can wait for examples/linuxfields/workflow.go after publishing
observed fields. Subsequent runs reuse that source as a regression fixture.
"""
import datetime,json,os,secrets,socket,subprocess,time,uuid
import sys
from linux_verification import service_args, space_name, linux_host
from client import ROOT,call

def main():
 state=ROOT/'work'/('linux-go-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 agent=secrets.token_hex(32);limited=secrets.token_hex(32)
 (state/'principals.json').write_text(json.dumps({agent:'agent',limited:'limited'}));(state/'principals.json').chmod(0o600)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';binary=os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/linux-example-go'));saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 report={'state_directory':str(state),'checks':{},'scope':'controlled Linux accessibility reads and Linux Go sandbox; not native business API' if linux_host() else 'controlled Linux accessibility reads, macOS Go sandbox; not native business API'}
 checks=report['checks'];log=(state/'service.log').open('w');process=None;run=None
 def launch():
  nonlocal process
  process=subprocess.Popen(service_args(binary,state,port),stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:
    if process.poll() is not None:raise RuntimeError('Service exited')
    time.sleep(.1)
  raise RuntimeError('Service not ready')
 def api(op,**args):return call(op,account_id='native',**args)
 def refused(op,**args):
  try:api(op,**args)
  except RuntimeError:return True
  raise AssertionError('Unexpectedly accepted '+op)
 def act(tool,**args):return api('capture.action',run_id=run,tool=tool,arguments=args)
 def start():
  nonlocal run
  run=api('capture.start')['run_id'];return act('desktop_snapshot')
 def stop():
  nonlocal run
  ended=api('capture.stop',run_id=run);assert ended['state']=='completed' and not ended.get('cleanup_error');run=None
 def setfield(name,value):
  snap=act('desktop_snapshot');node=next(n for n in snap['result']['nodes'] if n['name']==name and n['role']=='text_field')
  act('desktop_act',snapshot_id=snap['result']['snapshot_id'],ref=node['id'],action='set_value',value=value)
 def waitjob(job):
  for _ in range(400):
   j=api('job.get',job_id=job['id'])
   if j['state'] in ['completed','failed','canceled']:return j
   time.sleep(.1)
  raise RuntimeError('job still live after bounded observation')
 try:
  launch();owner=os.environ['WORKFLOW_TOKEN']
  policy={'fields':[{'key':'name','name':'Name','role':'text_field'},{'key':'notes','name':'Notes','role':'text_field'}],'max_calls':2}
  call('environment.put',id='desktop',kind='linux-space',space={'name':space_name(),'window_title':'CUA Fixture Form'},desktop_policy=policy)
  readiness=call('space.check',environment_id='desktop');assert readiness['runtime_ready'] and readiness['driver_attested'],readiness;report['readiness']=readiness;checks['pinned_cua_readiness']=True
  grants=['workflow.create','workflow.get','workflow.build','workflow.validate','workflow.run','job.get','job.cancel','evidence.artifact','schedule.create','schedule.get']
  call('account.put',id='native',environment_id='desktop',principals=['agent','limited'],grants={'agent':grants,'limited':['workflow.run','workflow.validate','workflow.get']},interactive_operations={'agent':['desktop.read'],'limited':['desktop.read']})
  initial=start();report['discovery_run']=run;report['discovery_ref']=initial['evidence_ref'];report['observed_fields']=initial['result']['nodes']
  (ROOT/'outputs/linux-go-discovery.json').write_text(json.dumps({'run_id':run,'observation':initial},indent=2)+'\n')
  print('Observed Linux UI: '+json.dumps(initial['result']['nodes']),flush=True)
  stop()
  source=ROOT/'examples/linuxfields/workflow.go'
  if not source.exists():
   print('Waiting for agent-authored source after observation',flush=True)
   deadline=time.monotonic()+300
   while not source.exists() and time.monotonic()<deadline:time.sleep(.25)
  assert source.exists(),'authoring source not supplied'
  spec={'name':'linux-fields','mode':'interactive','transport':'cua','read_only':True,'timeout_seconds':45,'operations':['desktop.read'],'evidence':[initial['evidence_ref']],'source':source.read_text()}
  checks['wrong_policy_binding_refused']=refused('workflow.create',**{**spec,'interactive_policy_sha256':'wrong'})
  checks['business_api_classification_refused']=refused('workflow.create',**{**spec,'mode':'application-api','transport':'native'})
  version=api('workflow.create',**spec);vid=version['id'];report['version_id']=vid
  api('workflow.build',version_id=vid)
  start();setfield('Name','Fresh '+uuid.uuid4().hex[:8]);setfield('Notes','Notes '+uuid.uuid4().hex[:8]);snap=act('desktop_snapshot')
  values={f['key']:next(n['value'] for n in snap['result']['nodes'] if n['name']==f['name'] and n['role']==f['role']) for f in policy['fields']}
  cases=[{'input':{'fields':fields},'expected':{k:values[k] for k in fields},'outcome_evidence':snap['evidence_ref']} for fields in [['name'],['notes'],['notes','name']]]
  os.environ['WORKFLOW_TOKEN']=limited;checks['validation_artifact_grant_required']=refused('workflow.validate',version_id=vid,cases=cases)
  os.environ['WORKFLOW_TOKEN']=agent
  checks['forged_outcome_refused']=refused('workflow.validate',version_id=vid,cases=[{**c,'expected':{'name':'forged'}} for c in cases])
  validated=api('workflow.validate',version_id=vid,cases=cases);assert validated['validated']
  assert all(c['match'] and c['interactive']['calls']=={'desktop.read':1} and len(c['interactive_evidence'])==3 for c in validated['validation']);report['validation']=validated['validation'];checks['three_fresh_go_comparisons']=True
  os.environ['WORKFLOW_TOKEN']=owner;stop()
  start();heldout='Held out '+uuid.uuid4().hex[:8];setfield('Name',heldout);stop()
  process.terminate();process.wait(timeout=45);launch();os.environ['WORKFLOW_TOKEN']=agent
  job=waitjob(api('workflow.run',version_id=vid,input={'fields':['name','notes']}));assert job['state']=='completed',job
  assert job['result']['output']=={'name':heldout,'notes':values['notes']};assert len(job['result']['interactive_evidence'])==2
  report['routine_job']=job;checks['held_out_state_after_restart']=True
  os.environ['WORKFLOW_TOKEN']=owner
  record=api('capture.get',run_id=job['capture_run_id']);assert record['state']=='completed' and not record.get('cleanup_error');checks['job_capture_drained']=True
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'workflow_run','arguments':{'account_id':'native','version_id':vid,'input':{'fields':['notes']}}}}
  mcp=json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True).stdout)['result'];assert not mcp.get('isError'),mcp
  mcpjob=waitjob(json.loads(mcp['content'][0]['text']));assert mcpjob['state']=='completed'
  cli=json.loads(subprocess.run([binary,'call','--state',str(state),'--url',endpoint,'job.get'],input=json.dumps({'account_id':'native','job_id':mcpjob['id']}),capture_output=True,text=True,check=True).stdout);assert cli['result']['output']=={'notes':values['notes']};checks['api_mcp_cli_execution']=True
  os.environ['WORKFLOW_TOKEN']=agent
  scheduled=api('schedule.create',version_id=vid,input={'fields':['name']},next=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=2)).isoformat(),interval_seconds=0)
  for _ in range(100):
   scheduled=api('schedule.get',schedule_id=scheduled['id'])
   if scheduled.get('last_job'):break
   time.sleep(.1)
  assert scheduled.get('last_job'),scheduled
  scheduled_job=waitjob({'id':scheduled['last_job']});assert scheduled_job['state']=='completed' and scheduled_job['result']['output']=={'name':heldout};checks['scheduled_execution']=True
  os.environ['WORKFLOW_TOKEN']=owner
  bad=waitjob(api('workflow.run',version_id=vid,input={'fields':['undeclared']}));assert bad['state']=='failed',bad;checks['undeclared_read_failed']=True
  # Observe a running owned capture before cancellation; direct capture calls
  # must not steal the workflow reservation even for the owner.
  pending=api('workflow.run',version_id=vid,input={'fields':['name']})
  for _ in range(400):
   pending=api('job.get',job_id=pending['id'])
   if pending.get('capture_run_id'):
    capture=api('capture.get',run_id=pending['capture_run_id'])
    if capture['state']=='running':break
   assert pending['state'] not in ['completed','failed','canceled'],pending
   time.sleep(.05)
  assert capture['state']=='running'
  checks['live_job_reservation_enforced']=refused('capture.action',run_id=pending['capture_run_id'],tool='desktop_snapshot',arguments={})
  cancel=api('job.cancel',job_id=pending['id']);assert cancel['state']=='canceled'
  ended=api('capture.get',run_id=pending['capture_run_id']);assert ended['state'] in ['interrupted','completed'] and not ended.get('cleanup_error'),ended
  checks['live_cancellation_drained']=True
  # Revocation must cancel/drain the principal's accepted job and forbid new work.
  os.environ['WORKFLOW_TOKEN']=agent
  future=api('schedule.create',version_id=vid,input={'fields':['name']},next=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat(),interval_seconds=0)
  pending=api('workflow.run',version_id=vid,input={'fields':['name']})
  os.environ['WORKFLOW_TOKEN']=owner;account=api('account.get')['account'];api('account.revoke',principal='agent',expected_revision=account['revision'])
  canceled=api('job.get',job_id=pending['id']);assert canceled['state']=='canceled',canceled
  assert not api('schedule.get',schedule_id=future['id'])['enabled'];checks['revocation_disabled_schedule']=True
  os.environ['WORKFLOW_TOKEN']=agent;checks['revoked_execution_refused']=refused('workflow.run',version_id=vid,input={'fields':['name']})
  os.environ['WORKFLOW_TOKEN']=owner
  start();snap=act('desktop_snapshot');assert any(n['name']=='Name' and n['value']==heldout for n in snap['result']['nodes']);stop();checks['revocation_drained_preserved_app']=True
  if linux_host():
   report['browser_regression']='not run on Linux; direct browser adapter remains macOS-only'
   assert all(c['execution']['cgroup_limits_applied'] and c['execution']['child_exited'] and c['execution']['limits_applied'] and len(c['execution']['namespaces'])==6 for c in validated['validation']),validated
   checks['linux_cgroup_execution']=True
  else:
   print('Linux saved Go runtime checks passed; running browser/Go regression',flush=True)
   subprocess.run([sys.executable,str(ROOT/'scripts/verify_fixture.py'),'--broker','--output',str(ROOT/'outputs/linux-go-browser-regression.json')],check=True)
   checks['browser_go_regression']=True
  report['status']='passed'
 finally:
  if run:
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();api('capture.stop',run_id=run)
   except Exception as error:report['cleanup_error']=str(error)
  if process and process.poll() is None:
   process.terminate()
   try:process.wait(timeout=45)
   except subprocess.TimeoutExpired:process.kill();process.wait();report['forced_shutdown']=True
  log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/linux-go-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'report':'outputs/linux-go-checks.json'}))
if __name__=='__main__':main()
