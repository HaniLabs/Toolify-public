#!/usr/bin/env python3
"""Real product capture against the pre-existing local Cua Linux GTK form.
The fixture is controlled; this does not validate saved Linux Go workflows.
"""
import json,os,secrets,socket,subprocess,time,uuid
from client import ROOT,call
from linux_verification import space_name

def event_inputs(env=None):
 env=os.environ if env is None else env
 required=('WORKFLOW_TEST_CUA_DAEMON','WORKFLOW_TEST_CUA_FIXTURE_LOG')
 missing=[name for name in required if not env.get(name)]
 if missing:
  raise RuntimeError('Set '+', '.join(missing)+' to the caller-selected daemon socket and guest fixture log path')
 return env[required[0]],env[required[1]]

def event_command(cli,space,daemon_socket,fixture_log):
 return [str(cli),'sb','exec',space,'--daemon',daemon_socket,'--','cat',fixture_log]

def main():
 daemon_socket,fixture_log=event_inputs()
 state=ROOT/'work'/('linux-capture-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 token=secrets.token_hex(32);(state/'principals.json').write_text(json.dumps({token:'agent'}));(state/'principals.json').chmod(0o600)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';binary=str(ROOT/'work/workflow-spaces');saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 report={'state':str(state),'controlled_linux_fixture':True,'saved_linux_go_workflows_verified':False};log=(state/'service.log').open('w');process=None;run=None
 def launch():
  nonlocal process
  process=subprocess.Popen([binary,'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--spaces-cua',str(ROOT/'work/cua-cli/bin/cua'),'--spaces-home',str(ROOT/'work/cua-spaces'),'--spaces-state',str(ROOT/'work/cua-spaces/sandboxes')],stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:
    if process.poll() is not None:raise RuntimeError('Service exited')
    time.sleep(.1)
  raise RuntimeError('Service not ready')
 def refused(op,**args):
  try:call(op,**args)
  except RuntimeError:return True
  raise AssertionError('Unexpectedly accepted '+op)
 def act(tool,**arguments):return call('capture.action',account_id='linux',run_id=run,tool=tool,arguments=arguments)
 try:
  launch();owner=os.environ['WORKFLOW_TOKEN']
  call('environment.put',id='desktop',kind='linux-space',space={'name':space_name(),'window_title':'CUA Fixture Form'})
  report['duplicate_space_refused']=refused('environment.put',id='duplicate',kind='linux-space',space={'name':space_name(),'window_title':'CUA Fixture Form'})
  call('account.put',id='linux',environment_id='desktop',principals=['agent'],grants={'agent':['capture.start','capture.action','capture.stop','capture.get','evidence.search']})
  call('environment.put',id='other',kind='browser',origins=['http://127.0.0.1:7320'])
  call('account.put',id='other',environment_id='other')
  started=call('capture.start',account_id='linux');run=started['run_id'];report['binding']=started['binding'];report['first_run']=run
  report['same_environment_busy']=refused('capture.start',account_id='linux')
  report['foreign_account_refused']=refused('capture.action',account_id='other',run_id=run,tool='desktop_snapshot')
  report['binding_injection_refused']=refused('capture.action',account_id='linux',run_id=run,tool='desktop_snapshot',arguments={'sandbox':'local:other'})
  first=act('desktop_snapshot');assert first['result']['nodes'] and first['images'] and first['artifacts']
  raw=call('evidence.artifact',account_id='linux',event_ref=first['artifacts'][0]);assert raw['mime_type']=='application/json';assert json.loads(raw['text'])['snapshot_id']==first['result']['snapshot_id']
  os.environ['WORKFLOW_TOKEN']=token
  report['artifact_grant_enforced']=refused('evidence.artifact',account_id='linux',event_ref=first['artifacts'][0])
  node=next(n for n in first['result']['nodes'] if n['name']=='Name' and n['role']=='text_field')
  value='Native product '+uuid.uuid4().hex[:12]
  act('desktop_act',snapshot_id=first['result']['snapshot_id'],ref=node['id'],action='set_value',value=value)
  report['stale_snapshot_refused']=refused('capture.action',account_id='linux',run_id=run,tool='desktop_act',arguments={'snapshot_id':first['result']['snapshot_id'],'ref':node['id'],'action':'set_value','value':'stale must not apply'})
  current=act('desktop_snapshot');assert any(n['name']=='Name' and n['value']==value for n in current['result']['nodes'])
  submit=next(n for n in current['result']['nodes'] if n['name']=='Submit' and n['role']=='button')
  act('desktop_act',snapshot_id=current['result']['snapshot_id'],ref=submit['id'],action='press')
  final=act('desktop_snapshot');assert any(n['name']=='Name' and n['value']==value for n in final['result']['nodes'])
  search=call('evidence.search',account_id='linux',run_id=run,limit=200);assert value not in json.dumps(search);report['ordinary_evidence_redacted']=True
  os.environ['WORKFLOW_TOKEN']=owner
  image=call('evidence.artifact',account_id='linux',event_ref=final['images'][0]);import base64
  (ROOT/'outputs/linux-space-product.png').write_bytes(base64.b64decode(image['data']))
  report['coverage']=call('capture.stop',account_id='linux',run_id=run);assert report['coverage']['state']=='completed';run=None
  # Confirm the app's own event log, independent of the product's action receipts.
  env={**os.environ,'CUA_HOME':str(ROOT/'work/cua-spaces'),'CUA_TELEMETRY':'0'}
  events=subprocess.run(event_command(ROOT/'work/cua-cli/bin/cua',space_name(),daemon_socket,fixture_log),capture_output=True,text=True,check=True,env=env)
  rows=[json.loads(line) for line in events.stdout.splitlines()];assert any(r.get('type')=='submit' and r.get('name')==value for r in rows);report['fixture_submit_verified']=True
  # Graceful restart keeps evidence and releases the lease; new refs cannot use old snapshots.
  process.terminate();process.wait(timeout=45);launch()
  run=call('capture.start',account_id='linux')['run_id'];report['second_run']=run
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'capture_action','arguments':{'account_id':'linux','run_id':run,'tool':'desktop_snapshot','arguments':{}}}}
  mcp=json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True).stdout)['result'];assert not mcp.get('isError'),mcp
  report['mcp_snapshot']=json.loads(mcp['content'][0]['text'])['result']['snapshot_id']
  report['old_session_snapshot_refused']=refused('capture.action',account_id='linux',run_id=run,tool='desktop_act',arguments={'snapshot_id':first['result']['snapshot_id'],'ref':node['id'],'action':'press'})
  cli=json.loads(subprocess.run([binary,'call','--state',str(state),'--url',endpoint,'capture.get'],input=json.dumps({'account_id':'linux','run_id':run}),capture_output=True,text=True,check=True).stdout);assert cli['state']=='running';report['cli_capture_state']=cli['state']
  account=call('account.get',account_id='linux')
  report['account_view_keys']=list(account)
  disconnected=call('account.disconnect',account_id='linux',expected_revision=account['account']['revision']);assert disconnected['account']['state']=='disconnected' and not disconnected['account']['change_pending']
  stopped=call('capture.get',account_id='linux',run_id=run);assert stopped['state']=='interrupted' and not stopped.get('cleanup_error');run=None
  report['disconnect_drained_capture']=True
  report['disconnected_start_refused']=refused('capture.start',account_id='linux')
  call('account.reconnect',account_id='linux',expected_revision=disconnected['account']['revision'])
  run=call('capture.start',account_id='linux')['run_id']
  persisted=act('desktop_snapshot');assert any(n['name']=='Name' and n['value']==value for n in persisted['result']['nodes']);report['app_state_preserved_on_reconnect']=True
  report['second_coverage']=call('capture.stop',account_id='linux',run_id=run);run=None
  print('Linux product API/MCP/CLI, protected evidence, refs, restart and app receipt passed',flush=True)
  subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'scripts/verify_fixture.py'),'--broker','--output',str(ROOT/'outputs/linux-space-browser-regression.json')],check=True)
  report['browser_go_regression']='passed';report['status']='passed'
 finally:
  if run:
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capture.stop',account_id='linux',run_id=run)
   except Exception as error:report['cleanup_error']=str(error)
  if process and process.poll() is None:
   process.terminate()
   try:process.wait(timeout=45)
   except subprocess.TimeoutExpired:process.kill();process.wait();report['forced_shutdown']=True
  log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/linux-space-product-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'report':'outputs/linux-space-product-checks.json'}))
if __name__=='__main__':main()
