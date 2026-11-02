#!/usr/bin/env python3
"""Public Linux D-Bus Go verifier. Cua exclusively owns UI interaction.
Requires the controlled examples/linuxdbus/app.py running in the configured Linux Space
(as provisioned by verify_linux_dbus.py). Reuses previously agent-authored Go.
"""
import datetime,json,os,secrets,socket,subprocess,time,uuid
from client import ROOT,call
from linux_verification import service_args, space_name, linux_host

def main():
 state=ROOT/'work'/('linux-native-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 agent,limited,ungranted=[secrets.token_hex(32) for _ in range(3)]
 (state/'principals.json').write_text(json.dumps({agent:'agent',limited:'limited',ungranted:'ungranted'}));(state/'principals.json').chmod(0o600)
 binary=os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/linux-example-native'))
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}'
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 report={'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),'state_directory':str(state),'controlled_fixture':True,'checks':{}}
 checks=report['checks'];log=(state/'service.log').open('w');process=None;run=None
 def launch():
  nonlocal process
  process=subprocess.Popen(service_args(binary,state,port),stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:
    if process.poll() is not None:raise RuntimeError('service exited')
    time.sleep(.1)
  raise RuntimeError('service not ready')
 def api(op,**args):return call(op,account_id='native',**args)
 def refused(op,**args):
  try:api(op,**args)
  except RuntimeError:return True
  raise AssertionError('Unexpectedly accepted '+op)
 def act(tool,**args):return api('capture.action',run_id=run,tool=tool,arguments=args)
 def start():
  nonlocal run
  started=api('capture.start');run=started['run_id'];assert started['capabilities']['saved_workflows'] and started['capabilities']['linux_dbus'];return started
 def stop():
  nonlocal run
  ended=api('capture.stop',run_id=run);assert ended['state']=='completed' and not ended.get('cleanup_error'),ended;run=None
 def control(name,verb,value=None):
  snap=act('desktop_snapshot')['result'];nodes=[n for n in snap['nodes'] if n['name']==name];assert len(nodes)==1,nodes
  args={'snapshot_id':snap['snapshot_id'],'ref':nodes[0]['id'],'action':verb}
  if value is not None:args['value']=value
  return act('desktop_act',**args)
 def observe(query,total):
  control('Search products','set_value',query);control('Lookup','press')
  for _ in range(30):
   snap=act('desktop_snapshot')
   try:value=json.loads(next(n['value'] for n in snap['result']['nodes'] if n['name']=='Result'))
   except ValueError:value={}
   if value.get('query')==query:break
   time.sleep(.1)
  assert value.get('query')==query and value['total_stock']==total,value
  return {'input':{'query':query},'expected':value,'outcome_evidence':snap['evidence_ref']}
 def waitjob(j):
  for _ in range(600):
   j=api('job.get',job_id=j['id'])
   if j['state'] in ['completed','failed','canceled']:return j
   time.sleep(.1)
  raise RuntimeError('job still live after observation window')
 def running(j):
  for _ in range(600):
   j=api('job.get',job_id=j['id'])
   if j.get('capture_run_id') and api('capture.get',run_id=j['capture_run_id'])['state']=='running':return j
   assert j['state'] not in ['completed','failed','canceled'],j
   time.sleep(.02)
  raise RuntimeError('capture not running after observation window')
 def drained(j):
  cap=api('capture.get',run_id=j['capture_run_id']);assert cap['state'] in ['completed','interrupted'] and not cap.get('cleanup_error'),cap
  return cap
 try:
  launch();owner=os.environ['WORKFLOW_TOKEN']
  policy={'operation':'catalog.lookup','argument':'query','method':{'bus_name':'org.workflow.EvidenceFixture','object_path':'/org/workflow/EvidenceFixture','interface':'org.workflow.EvidenceFixture','member':'Lookup','read_only_assurance':'Controlled fixture source implements read-only catalog lookup without UI or dataset mutation.','max_input_bytes':200,'max_output_bytes':65536,'max_calls':1},'outcome':{'name':'Result','role':'text_field'}}
  call('environment.put',id='desktop',kind='linux-space',space={'name':space_name(),'window_title':'Workflow D-Bus Catalog'},linux_dbus=True,dbus_policy=policy,native_operations=['catalog.lookup'])
  grants=['workflow.create','workflow.get','workflow.build','workflow.validate','workflow.run','job.get','job.cancel','evidence.artifact','schedule.create','schedule.get']
  call('account.put',id='native',environment_id='desktop',principals=['agent','limited','ungranted'],grants={'agent':grants,'limited':['workflow.run','workflow.validate'],'ungranted':grants},native_operations={'agent':['catalog.lookup'],'limited':['catalog.lookup']})
  start();discovery=observe('blue',19);discovery_run=run
  events=api('evidence.search',run_id=run,kind='linux.dbus.message',limit=200)['events']
  refs=[]
  for ev in events:
   raw=json.loads(api('evidence.artifact',event_ref=run+'/'+ev['id'])['text'])
   if raw.get('member')=='Lookup' and raw.get('type')=='method_call':refs.append(run+'/'+ev['id'])
  assert refs;stop();report['discovery_refs']=refs
  spec={'name':'linux-catalog','mode':'application-api','transport':'native','read_only':True,'timeout_seconds':45,'operations':['catalog.lookup'],'evidence':refs,'source':(ROOT/'examples/linuxdbus/workflow.go').read_text()}
  checks['wrong_policy_hash_refused']=refused('workflow.create',**{**spec,'native_policy_sha256':'wrong'})
  checks['ui_only_discovery_refused']=refused('workflow.create',**{**spec,'evidence':[discovery['outcome_evidence']]})
  version=api('workflow.create',**spec);vid=version['id'];report['version_id']=vid;assert version['spec']['native_policy_sha256']
  api('workflow.build',version_id=vid)
  faulty_source=spec['source'].replace('return json.NewEncoder(os.Stdout).Encode(result)', 'if input.Query == "forged-output-check" { result.Total++ }; return json.NewEncoder(os.Stdout).Encode(result)')
  assert faulty_source!=spec['source']
  faulty=api('workflow.create',**{**spec,'name':'linux-catalog-fault-check','source':faulty_source});api('workflow.build',version_id=faulty['id'])
  start();cases=[observe(q,total) for q,total in [('red',3),('absent-'+uuid.uuid4().hex[:8],0),('blue',19)]];stop()
  os.environ['WORKFLOW_TOKEN']=limited;checks['artifact_grant_required']=refused('workflow.validate',version_id=vid,cases=cases)
  os.environ['WORKFLOW_TOKEN']=ungranted;checks['native_grant_required']=refused('workflow.validate',version_id=vid,cases=cases)
  os.environ['WORKFLOW_TOKEN']=agent
  checks['forged_expected_refused']=refused('workflow.validate',version_id=vid,cases=[{**c,'expected':{'forged':True}} for c in cases])
  checks['discovery_outcome_refused']=refused('workflow.validate',version_id=vid,cases=[discovery,cases[0]])
  validated=api('workflow.validate',version_id=vid,cases=cases);assert validated['validated'],validated
  assert all(c['match'] and c['native']['calls']=={'catalog.lookup':1} and len(c['native_evidence'])==1 for c in validated['validation']),validated
  report['validation']=validated['validation'];checks['three_fresh_ui_go_comparisons']=True
  checked_faulty=api('workflow.validate',version_id=faulty['id'],cases=cases);assert checked_faulty['validated']
  wrong=waitjob(api('workflow.run',version_id=faulty['id'],input={'query':'forged-output-check'}));assert wrong['state']=='failed' and 'last attested D-Bus reply' in wrong.get('error',''),wrong
  report['forged_output_job']=wrong;checks['invented_routine_output_refused']=True
  print('Three protected UI comparisons and forged routine output refusal passed',flush=True)
  os.environ['WORKFLOW_TOKEN']=owner;process.terminate();process.wait(timeout=45);launch();os.environ['WORKFLOW_TOKEN']=agent
  job=waitjob(api('workflow.run',version_id=vid,input={'query':'notebook'}));assert job['state']=='completed',job
  assert job['result']['output']['total_stock']==10;report['routine_job']=job;checks['held_out_input_after_restart']=True
  os.environ['WORKFLOW_TOKEN']=owner;cap=drained(job);assert cap['state']=='completed'
  r=job['capture_run_id'];ops=api('evidence.search',run_id=r,kind='linux.dbus.operation',limit=10)['events'];assert len(ops)==1
  assert not api('evidence.search',run_id=r,kind='action.end',limit=10)['events']
  raw=json.loads(api('evidence.artifact',event_ref=job['result']['native_evidence'][0])['text']);assert raw['reply']['result']==job['result']['output']
  assert 'notebook' not in json.dumps(ops)
  ownership=json.loads((state/'state.json').read_text())['space_ownership'][r];assert len(ownership['observers'])==2
  checks['routine_direct_ipc_protected_audit_and_drained_ownership']=True
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'workflow_run','arguments':{'account_id':'native','version_id':vid,'input':{'query':'pen'}}}}
  mcp=json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',text=True,capture_output=True,check=True).stdout)['result'];assert not mcp.get('isError'),mcp
  mcpjob=waitjob(json.loads(mcp['content'][0]['text']));assert mcpjob['state']=='completed',mcpjob
  cli=json.loads(subprocess.run([binary,'call','--state',str(state),'--url',endpoint,'job.get'],input=json.dumps({'account_id':'native','job_id':mcpjob['id']}),text=True,capture_output=True,check=True).stdout);assert cli['result']['output']['total_stock']==12
  checks['mcp_run_cli_result']=True
  os.environ['WORKFLOW_TOKEN']=ungranted;checks['ungranted_run_refused']=refused('workflow.run',version_id=vid,input={'query':'blue'})
  os.environ['WORKFLOW_TOKEN']=agent
  scheduled=api('schedule.create',version_id=vid,input={'query':'red'},next=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=2)).isoformat(),interval_seconds=0)
  for _ in range(200):
   scheduled=api('schedule.get',schedule_id=scheduled['id'])
   if scheduled.get('last_job'):break
   time.sleep(.1)
  assert scheduled.get('last_job'),scheduled
  sj=waitjob({'id':scheduled['last_job']});assert sj['state']=='completed' and sj['result']['output']['total_stock']==3,sj;checks['scheduled_execution']=True
  bad=waitjob(api('workflow.run',version_id=vid,input={'query':'blue','extra':True}));assert bad['state']=='failed',bad;checks['invalid_input_job_failed']=True
  os.environ['WORKFLOW_TOKEN']=owner
  pending=running(api('workflow.run',version_id=vid,input={'query':'blue'}))
  checks['job_reservation_enforced']=refused('capture.action',run_id=pending['capture_run_id'],tool='desktop_snapshot',arguments={})
  canceled=api('job.cancel',job_id=pending['id']);assert canceled['state']=='canceled',canceled;drained(pending);checks['live_cancellation_drained']=True
  os.environ['WORKFLOW_TOKEN']=agent
  future=api('schedule.create',version_id=vid,input={'query':'blue'},next=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat(),interval_seconds=0)
  pending=api('workflow.run',version_id=vid,input={'query':'blue'})
  os.environ['WORKFLOW_TOKEN']=owner;pending=running(pending);account=api('account.get')['account'];api('account.revoke',principal='agent',expected_revision=account['revision'])
  assert api('job.get',job_id=pending['id'])['state']=='canceled';drained(pending)
  assert not api('schedule.get',schedule_id=future['id'])['enabled']
  os.environ['WORKFLOW_TOKEN']=agent;checks['revoked_execution_refused']=refused('workflow.run',version_id=vid,input={'query':'blue'})
  os.environ['WORKFLOW_TOKEN']=owner;start();preserved=act('desktop_snapshot')['result'];assert json.loads(next(n['value'] for n in preserved['nodes'] if n['name']=='Result'))==cases[-1]['expected'];stop()
  checks['revocation_drained_and_app_preserved']=True
  if linux_host():
   assert all(c['execution']['cgroup_limits_applied'] and c['execution']['child_exited'] for c in validated['validation'])
   checks['linux_cgroup_execution']=True
  report['all_checks_passed']=True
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
  (ROOT/'outputs/linux-native-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'passed':report['all_checks_passed'],'checks':len(checks),'report':'outputs/linux-native-checks.json'}))
if __name__=='__main__':main()
