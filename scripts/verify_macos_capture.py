#!/usr/bin/env python3
"""Public native capture/recovery against the controlled AppKit fixture.
Only a private test daemon, coordinator and recorded proxy are crashed.
The product recovery endpoint itself performs no process termination.
"""
import base64,datetime,json,os,pathlib,secrets,signal,socket,subprocess,tempfile,time,uuid
from client import ROOT,call

def main():
 state=ROOT/'work'/('mac-public-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 agent,limited=[secrets.token_hex(32) for _ in range(2)]
 (state/'principals.json').write_text(json.dumps({agent:'agent',limited:'limited'}));(state/'principals.json').chmod(0o600)
 binary=os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/workflow-macos-public'))
 helper=ROOT/'work/verify-macos-recovery'
 shared=pathlib.Path.home()/'Library/Caches/cua-driver/cua-driver.sock'
 def peer(path):
  with socket.socket(socket.AF_UNIX) as s:s.connect(str(path));return s.getsockopt(0,2)
 shared_pid=peer(shared)
 short=pathlib.Path(tempfile.mkdtemp(prefix='wf-mac-public-',dir='/tmp'));private=short/'s';daemon_socket=private
 subprocess.run(['/usr/bin/open','-n','-g','-a','/Applications/CuaDriver.app','--args','serve','--socket',str(private),'--pid-file',str(short/'pid'),'--no-permissions-gate','--no-overlay'],check=True)
 for _ in range(100):
  try:private_pid=peer(private);break
  except OSError:time.sleep(.1)
 else:raise RuntimeError('private daemon did not start')
 assert private_pid!=shared_pid
 with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 report={'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),'state_directory':str(state),'controlled_fixture':True,'checks':{},'saved_macos_workflows_tested':False,'workflow_verifier':'scripts/verify_macos_workflows.py','shared_daemon_pid':shared_pid,'private_daemon_pid':private_pid}
 checks=report['checks'];log=(state/'service.log').open('w');process=None;run=None;owned_file=None
 def launch():
  nonlocal process
  process=subprocess.Popen([binary,'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--native-socket',str(daemon_socket)],stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:
    if process.poll() is not None:raise RuntimeError('private product service exited')
    time.sleep(.1)
  raise RuntimeError('service not ready')
 def api(op,**kw):return call(op,account_id='native',**kw)
 def refused(op,phrase='',**kw):
  try:api(op,**kw)
  except RuntimeError as e:assert phrase in str(e),str(e);return True
  raise AssertionError('Unexpectedly admitted '+op)
 def act(tool,**kw):return api('capture.action',run_id=run,tool=tool,arguments=kw)
 def snap():return act('desktop_snapshot')
 def setvalue(value):
  s=snap()['result'];node=next(n for n in s['nodes'] if n.get('label')=='Search products')
  return act('desktop_act',snapshot_id=s['snapshot_id'],ref=node['element_token'],action='set_value',value=value)
 def result(snapshot):return json.loads(next(n['value'] for n in snapshot['result']['nodes'] if n.get('label')=='Result'))
 def mcp(op,args):
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':op.replace('.','_'),'arguments':args}}
  response=json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True).stdout)['result']
  assert not response.get('isError'),response
  return response
 def cli(op,args):return json.loads(subprocess.run([binary,'call','--state',str(state),'--url',endpoint,op],input=json.dumps(args),capture_output=True,text=True,check=True).stdout)
 def live(pid):
  st=subprocess.run(['/bin/ps','-p',str(pid),'-o','stat='],capture_output=True,text=True).stdout.strip();return bool(st) and not st.startswith('Z')
 def kill_owned(which):
  subprocess.run([str(helper),'signal-owned',str(owned_file),which],check=True)
  pid=owned['client' if which=='client' else 'daemon']['pid']
  for _ in range(100):
   if not live(pid):return
   time.sleep(.05)
  raise RuntimeError('owned process did not exit')
 try:
  launch();owner=os.environ['WORKFLOW_TOKEN']
  cap=call('capabilities')['macos_native'];assert cap['configured'] and cap['saved_workflows'] and cap['tasks']
  host=call('host.check');assert host['native_desktop_adapter'] and not host['app_daemon_permissions']['capture_verified']
  call('environment.put',id='desktop',kind='macos-native',macos={'bundle_id':'org.workflow.NativeFixture','window_title':'Workflow Native Catalog'})
  try:call('environment.put',id='duplicate',kind='macos-native',macos={'bundle_id':'org.workflow.NativeFixture','window_title':'Other'})
  except RuntimeError:checks['one_environment_per_bundle']=True
  else:raise AssertionError('app bundle shared across environments')
  call('account.put',id='native',environment_id='desktop',principals=['agent','limited'],grants={'agent':['capture.start','capture.action','capture.stop','capture.get','evidence.search','evidence.artifact'],'limited':['capture.action','capture.get','evidence.search']})
  call('environment.put',id='other-env',kind='macos-native',macos={'bundle_id':'org.workflow.UnavailableFixture','window_title':'Other'})
  call('account.put',id='other',environment_id='other-env')
  checks['invalid_task_outcome_refused']=refused('task.create',phrase='desktop_ui',description='Invalid outcome',expected={'value':1})
  os.environ['WORKFLOW_TOKEN']=agent
  started=api('capture.start');run=started['run_id'];binding=started['binding'];report['binding']=binding
  os.environ['WORKFLOW_TOKEN']=limited;checks['raw_snapshot_requires_artifact_grant']=refused('capture.action',phrase='evidence.artifact',run_id=run,tool='desktop_snapshot',arguments={})
  os.environ['WORKFLOW_TOKEN']=agent
  unique='native-private-'+uuid.uuid4().hex[:12];assert setvalue(unique)['result']['outcome_verified']
  observed=snap();assert any(n.get('value')==unique for n in observed['result']['nodes'])
  events=api('evidence.search',run_id=run,limit=200)['events'];assert unique not in json.dumps(events);checks['ordinary_evidence_redacted']=True
  raw=api('evidence.artifact',event_ref=observed['artifacts'][0]);assert unique in raw['text'];checks['protected_tree_retrievable']=True
  os.environ['WORKFLOW_TOKEN']=owner
  try:call('evidence.artifact',account_id='other',event_ref=observed['artifacts'][0])
  except RuntimeError:checks['artifact_account_isolation']=True
  else:raise AssertionError('cross-account raw artifact leaked')
  try:call('capture.start',account_id='other')
  except RuntimeError as e:assert 'already leased' in str(e);checks['global_desktop_lease']=True
  else:raise AssertionError('concurrent native desktop admitted')
  os.environ['WORKFLOW_TOKEN']=agent
  assert setvalue('blue')['result']['outcome_verified']
  before=snap();node=next(n for n in before['result']['nodes'] if n.get('label')=='Lookup');args={'snapshot_id':before['result']['snapshot_id'],'ref':node['element_token'],'action':'press'}
  delivery=act('desktop_act',**args)['result'];assert delivery['dispatched'] and delivery['effect']=='unverifiable' and not delivery['outcome_verified'];report['press_delivery']=delivery
  checks['press_delivery_not_outcome']=True
  checks['stale_token_refused']=refused('capture.action',run_id=run,tool='desktop_act',arguments=args)
  observed=snap();assert result(observed)['total_stock']==19 and result(observed)['query']=='blue';checks['real_native_result_verified']=True
  ui=json.loads(api('evidence.artifact',event_ref=observed['artifacts'][0])['text']);assert ui['pid']==binding['pid'] and ui['window_id']==binding['window_id'] and ui['screenshot_frame_valid']
  assert not any(n['role']=='AXMenuBar' for n in ui['elements']);checks['window_scope_and_menu_exclusion']=True
  request_args={'account_id':'native','run_id':run,'tool':'desktop_snapshot','arguments':{}}
  response=mcp('capture.action',request_args);assert json.loads(response['content'][0]['text'])['result']['snapshot_id'];checks['mcp_native_snapshot']=True
  png=mcp('evidence.artifact',{'account_id':'native','event_ref':observed['images'][0]});images=[b for b in png['content'] if b['type']=='image'];assert len(images)==1
  (ROOT/'outputs/macos-public-latest.png').write_bytes(base64.b64decode(images[0]['data']));checks['mcp_native_png']=True
  assert cli('capture.get',{'account_id':'native','run_id':run})['state']=='running';checks['cli_capture_record']=True
  completed=api('capture.stop',run_id=run);assert completed['state']=='completed';first_run=run;run=None;report['first_run']=first_run;report['coverage']=completed['coverage']
  os.environ['WORKFLOW_TOKEN']=owner
  restarted=api('capture.start');run=restarted['run_id'];assert restarted['binding']==binding and result(snap())['total_stock']==19
  checks['same_app_state_after_clean_reattach']=True
  a=api('account.get')['account'];api('account.disconnect',expected_revision=a['revision'])
  ended=api('capture.get',run_id=run);assert ended['state']=='interrupted' and not ended.get('cleanup_error');run=None;checks['disconnect_drains_session']=True
  process.terminate();process.wait(timeout=45);launch()
  assert api('account.get')['account']['state']=='disconnected' and api('capture.get',run_id=first_run)['state']=='completed';checks['capture_and_account_persist']=True
  a=api('account.get')['account'];api('account.reconnect',expected_revision=a['revision'])
  started=api('capture.start');run=started['run_id'];assert result(snap())['total_stock']==19
  stored=json.loads((state/'state.json').read_text());owned=stored['macos_ownership'][run];assert owned['daemon']['pid']==private_pid and private_pid!=shared_pid
  owned_file=state/'crash-ownership.json';owned_file.write_text(json.dumps(owned));owned_file.chmod(0o600)
  checks['active_cleanup_refused']=refused('capture.verify_cleanup',run_id=run)
  process.kill();process.wait(timeout=10);launch()
  interrupted=api('capture.get',run_id=run);assert interrupted['state']=='interrupted' and interrupted['cleanup_error'];report['interrupted_capture']=interrupted
  checks['restart_fences_capture']=refused('capture.start',phrase='cleanup unverified')
  checks['unresolved_cleanup_evidence_preserved']=refused('evidence.delete',phrase='unresolved cleanup',run_id=run)
  proxy_live=live(owned['client']['pid']);report['proxy_survived_coordinator_crash']=proxy_live
  if proxy_live:checks['live_proxy_recovery_refused']=refused('capture.verify_cleanup',phrase='proxy',run_id=run)
  else:checks['exited_proxy_does_not_clear_daemon_uncertainty']=refused('capture.verify_cleanup',phrase='original native daemon still running',run_id=run)
  os.environ['WORKFLOW_TOKEN']=agent;checks['cleanup_owner_only']=refused('capture.verify_cleanup',phrase='owner required',run_id=run);os.environ['WORKFLOW_TOKEN']=owner
  if live(owned['client']['pid']):kill_owned('client')
  checks['live_daemon_recovery_refused']=refused('capture.verify_cleanup',phrase='original native daemon still running',run_id=run)
  checks['caller_supplied_closure_claim_refused']=refused('capture.verify_cleanup',phrase='original native daemon still running',run_id=run,checkpoint={'phase':'closed','session_end_acknowledged':True})
  assert peer(private)==private_pid and peer(shared)==shared_pid;checks['verification_does_not_stop_daemons']=True
  kill_owned('daemon')
  a=api('account.get')['account'];api('account.disconnect',expected_revision=a['revision'])
  recovered=api('capture.verify_cleanup',run_id=run);assert recovered['state']=='interrupted' and recovered['cleanup_error']==interrupted['cleanup_error'] and recovered['cleanup_verification']['method']=='macos-recorded-session-quiescence-v2'
  assert api('account.get')['account']['state']=='disconnected';checks['recovery_preserves_history_and_disconnection']=True
  report['recovered_capture']=recovered
  assert cli('capture.get',{'account_id':'native','run_id':run})['cleanup_verification']==recovered['cleanup_verification'];checks['cli_cleanup_receipt']=True
  checks['duplicate_recovery_refused']=refused('capture.verify_cleanup',run_id=run)
  # Controlled checkpoint fault: keep the durable intermediate proof but remove
  # only the final state transition, modeling death after global fence removal.
  process.terminate();process.wait(timeout=45)
  stored=json.loads((state/'state.json').read_text());assert stored['macos_cleanup_receipts'][run]['evidence_ref']==recovered['cleanup_verification']['evidence_ref']
  del stored['captures'][run]['cleanup_verification'];(state/'state.json').write_text(json.dumps(stored));daemon_socket=shared;launch()
  resumed=api('capture.verify_cleanup',run_id=run);assert resumed['state']=='interrupted' and resumed['cleanup_verification'];checks['simulated_receipt_checkpoint_resume']=True
  assert api('account.get')['account']['state']=='disconnected'
  process.terminate();process.wait(timeout=45);launch()
  assert api('capture.get',run_id=run)['cleanup_verification']==resumed['cleanup_verification'];checks['recovery_receipt_persists']=True
  a=api('account.get')['account'];api('account.reconnect',expected_revision=a['revision'])
  fresh=api('capture.start');run=fresh['run_id'];assert fresh['binding']==binding and result(snap())['total_stock']==19
  assert api('capture.stop',run_id=run)['state']=='completed';run=None
  assert peer(shared)==shared_pid;checks['explicit_reattach_preserves_app_and_shared_daemon']=True
  export=subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'integrations/bench_export.py'),'--account','native','--run',first_run,'--url',endpoint,'--token-file',str(state/'owner.token'),'--include-images','--output',str(state/'bench')],capture_output=True,text=True,check=True,timeout=90)
  report['bench_export']=json.loads(export.stdout);assert report['bench_export']['images']>0 and report['bench_export']['image_pixels_roundtrip_verified'];checks['bench_image_roundtrip']=True
  report['status']='passed'
 finally:
  if process and process.poll() is None:
   try:
    os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip()
    if run:api('capture.stop',run_id=run)
   except Exception:pass
   process.terminate()
   try:process.wait(timeout=45)
   except subprocess.TimeoutExpired:process.kill();process.wait();report['forced_service_shutdown']=True
  if owned_file:
   for which in ['client','daemon']:
    subprocess.run([str(helper),'signal-owned',str(owned_file),which],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  else:
   try:
    if peer(private)==private_pid and private_pid!=shared_pid:os.kill(private_pid,signal.SIGTERM)
   except OSError:pass
  log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/macos-public-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'checks':len(checks),'report':'outputs/macos-public-checks.json'}))
if __name__=='__main__':main()
