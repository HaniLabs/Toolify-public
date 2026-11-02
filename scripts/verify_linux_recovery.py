#!/usr/bin/env python3
"""Crash only the private coordinator and its attested MCP client.
Recovery itself is read-only and never kills a process or touches the guest.
"""
import json,os,secrets,signal,socket,subprocess,time,uuid
from client import ROOT,call
import sys
from linux_verification import service_args, space_name, linux_host

def main():
 state=ROOT/'work'/('linux-recovery-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 token=secrets.token_hex(32);(state/'principals.json').write_text(json.dumps({token:'reader'}));(state/'principals.json').chmod(0o600)
 binary=os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/linux-example-recovery'))
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']}
 report={'state_directory':str(state),'checks':{},'scope':'local Linux Cua MCP client cleanup; app retained; no action outcome or replay claim' if linux_host() else 'local macOS Cua MCP client cleanup; guest app/VM retained; no action outcome or replay claim'};checks=report['checks']
 process=None;other=None;client=None;client_identity=None;run=None;log=(state/'service.log').open('w');other_log=None
 def freeport():
  with socket.socket() as sock:sock.bind(('127.0.0.1',0));return sock.getsockname()[1]
 port=freeport();endpoint=f'http://127.0.0.1:{port}'
 def args(directory,port):
  return service_args(binary,directory,port)
 def select(directory,url):os.environ['WORKFLOW_URL']=url;os.environ['WORKFLOW_TOKEN']=(directory/'owner.token').read_text().strip()
 def ready(p,directory,url):
  for _ in range(100):
   try:select(directory,url);call('capabilities');return
   except Exception:
    if p.poll() is not None:raise RuntimeError('private service exited')
    time.sleep(.1)
  raise RuntimeError('private service not ready')
 def launch():
  nonlocal process
  process=subprocess.Popen(args(state,port),stdout=log,stderr=log);ready(process,state,endpoint)
 def api(op,**kw):return call(op,account_id='native',**kw)
 def denied(op,phrase='',**kw):
  try:api(op,**kw)
  except RuntimeError as e:assert phrase in str(e),str(e);return True
  raise AssertionError('unexpectedly admitted '+op)
 def identity(pid):
  if linux_host():
   from pathlib import Path
   stat=Path(f'/proc/{pid}/stat').read_text();start=stat[stat.rindex(')')+1:].split()[19]
   return f'{pid}:'+Path('/proc/sys/kernel/random/boot_id').read_text().strip()+':'+start
  return subprocess.run(['/bin/ps','-ww','-p',str(pid),'-o','lstart=,command='],capture_output=True,text=True).stdout.strip()
 def signal_client(sig):
  if linux_host():
   fd=os.pidfd_open(client)
   try:
    assert identity(client)==client_identity and os.getpgid(client)==client
    signal.pidfd_send_signal(fd,sig)
   finally:os.close(fd)
  else:
   assert identity(client)==client_identity and os.getpgid(client)==client
   os.kill(client,sig)
 def live(pid):
  status=subprocess.run(['/bin/ps','-p',str(pid),'-o','stat='],capture_output=True,text=True).stdout.strip();return bool(status) and not status.startswith('Z')
 def kill_client():
  nonlocal client
  if client and live(client):
   assert identity(client)==client_identity and os.getpgid(client)==client,'private MCP process identity changed'
   signal_client(signal.SIGKILL)
   for _ in range(100):
    if not live(client):break
    time.sleep(.05)
   else:raise RuntimeError('private MCP did not exit')
  client=None
 try:
  launch();owner=os.environ['WORKFLOW_TOKEN']
  call('environment.put',id='desktop',kind='linux-space',space={'name':space_name(),'window_title':'CUA Fixture Form'})
  call('account.put',id='native',environment_id='desktop',principals=['reader'])
  value='Recovery '+uuid.uuid4().hex[:8]
  task=api('task.create',description='Set Name then retain interruption evidence without replay.',expected={'desktop_ui':{'window_title':'CUA Fixture Form','nodes':[{'name':'Name','role':'text_field','value':value}]}},max_actions=20)
  task=api('task.start',task_id=task['id']);run=task['run_id'];report['run_id']=run;report['task_id']=task['id']
  def action(tool,**args):return api('task.action',task_id=task['id'],tool=tool,arguments=args)
  snap=action('desktop_snapshot');node=next(n for n in snap['result']['nodes'] if n['name']=='Name' and n['role']=='text_field')
  action('desktop_act',snapshot_id=snap['result']['snapshot_id'],ref=node['id'],action='set_value',value=value)
  before=action('desktop_snapshot');assert any(n['name']=='Name' and n['value']==value for n in before['result']['nodes'])
  report['before_evidence']=before['evidence_ref'];record=api('capture.get',run_id=run)
  stored=json.loads((state/'state.json').read_text());owned=stored['space_ownership'][run]
  client=owned['pid'];client_identity=identity(client)
  command=subprocess.run(['/bin/ps','-ww','-p',str(client),'-o','command='],capture_output=True,text=True,check=True).stdout
  assert '--sandbox '+space_name() in command and ' mcp ' in command and os.getpgid(client)==client and owned['process_group']==client
  if linux_host():assert owned['identity']==client_identity and owned['host_os']=='linux'
  assert 'space_ownership' not in record and owned['identity'] not in json.dumps(record);checks['private_ownership_persisted']=True
  checks['active_capture_refused']=denied('capture.verify_cleanup',run_id=run)
  print('Freezing only the private MCP client and crashing its test coordinator',flush=True)
  signal_client(signal.SIGSTOP);process.kill();process.wait(timeout=10);launch()
  assert live(client) and identity(client)==client_identity,'MCP did not survive the private crash; live refusal not exercised'
  interrupted=api('capture.get',run_id=run);assert interrupted['state']=='interrupted' and interrupted.get('cleanup_error');report['interrupted_capture']=interrupted
  checks['new_capture_fenced']=denied('capture.start',phrase='cleanup unverified')
  checks['live_client_refused']=denied('capture.verify_cleanup',phrase='client is still running',run_id=run)
  assert identity(client)==client_identity and live(client);checks['verification_did_not_kill']=True
  os.environ['WORKFLOW_TOKEN']=token;checks['owner_required']=denied('capture.verify_cleanup',phrase='owner required',run_id=run);os.environ['WORKFLOW_TOKEN']=owner
  kill_client()
  # An independent product instance holding the same canonical Space lease must
  # also block recovery, even though the interrupted instance's client is gone.
  other_state=ROOT/'work'/('linux-recovery-contender-'+uuid.uuid4().hex[:10]);other_state.mkdir(mode=0o700);other_port=freeport();other_url=f'http://127.0.0.1:{other_port}';other_log=(other_state/'service.log').open('w')
  other=subprocess.Popen(args(other_state,other_port),stdout=other_log,stderr=other_log);ready(other,other_state,other_url)
  call('environment.put',id='desktop',kind='linux-space',space={'name':space_name(),'window_title':'CUA Fixture Form'});call('account.put',id='native',environment_id='desktop')
  competing=api('capture.start');select(state,endpoint)
  checks['cross_service_lease_refused']=denied('capture.verify_cleanup',phrase='already leased',run_id=run)
  select(other_state,other_url);assert api('capture.stop',run_id=competing['run_id'])['state']=='completed';other.terminate();other.wait(timeout=45);other=None;select(state,endpoint)
  # Cleanup proof must preserve a disconnected account, not reconnect it.
  account=api('account.get')['account'];disconnected=api('account.disconnect',expected_revision=account['revision']);assert disconnected['account']['state']=='disconnected'
  recovered=api('capture.verify_cleanup',run_id=run);assert recovered['state']=='interrupted' and recovered['cleanup_error']==interrupted['cleanup_error'] and recovered['cleanup_verification']['method']=='local-linux-space-client-quiescence-v1'
  rows=api('evidence.search',run_id=run,kind='capture.cleanup_verified',limit=10)['events'];assert len(rows)==1;proof=rows[0]['data']['proof']
  assert all(proof[k] is True for k in ['original_client_absent','client_process_group_absent','space_lease_held','guest_untouched'])
  assert owned['home'] not in json.dumps(rows) and owned['state_directory'] not in json.dumps(rows);checks['scoped_receipt_no_private_paths']=True
  assert api('account.get')['account']['state']=='disconnected';checks['disconnected_account_preserved']=True
  checks['duplicate_receipt_refused']=denied('capture.verify_cleanup',run_id=run)
  report['recovered_capture']=recovered;report['proof']=proof
  process.terminate();process.wait(timeout=45);launch()
  assert api('capture.get',run_id=run)['cleanup_verification']==recovered['cleanup_verification'];checks['receipt_persisted_after_restart']=True
  kept=api('task.get',task_id=task['id']);assert kept['state']=='interrupted' and kept['run_id']==run;checks['task_not_replayed']=True
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'capture_get','arguments':{'account_id':'native','run_id':run}}}
  mcp=json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True).stdout)['result'];assert not mcp.get('isError');assert json.loads(mcp['content'][0]['text'])['cleanup_verification']==recovered['cleanup_verification']
  cli=json.loads(subprocess.run([binary,'call','--state',str(state),'--url',endpoint,'capture.get'],input=json.dumps({'account_id':'native','run_id':run}),capture_output=True,text=True,check=True).stdout);assert cli['state']=='interrupted' and cli['cleanup_verification'];checks['api_mcp_cli_receipt']=True
  current=api('account.get')['account'];api('account.reconnect',expected_revision=current['revision'])
  fresh=api('capture.start');fresh_run=fresh['run_id'];assert fresh['binding']['process_id']==record['process_id']
  snap=api('capture.action',run_id=fresh_run,tool='desktop_snapshot',arguments={});assert any(n['name']=='Name' and n['value']==value for n in snap['result']['nodes']);checks['same_app_state_preserved']=True
  checks['old_snapshot_refused']=denied('capture.action',run_id=fresh_run,tool='desktop_act',arguments={'snapshot_id':before['result']['snapshot_id'],'ref':node['id'],'action':'set_value','value':'must not apply'})
  assert api('capture.stop',run_id=fresh_run)['state']=='completed';report['fresh_run']=fresh_run;run=None
  process.terminate();process.wait(timeout=45);process=None
  print('Real Linux crash recovery passed; checking saved Linux Go and browser regression',flush=True)
  subprocess.run([sys.executable,str(ROOT/'scripts/verify_linux_workflows.py')],env={**os.environ,'WORKFLOW_TEST_BINARY':binary},check=True)
  checks['saved_go_regression' if linux_host() else 'saved_go_and_browser_regression']=True;report['status']='passed'
 finally:
  kill_client()
  for p in [other,process]:
   if p and p.poll() is None:
    p.terminate()
    try:p.wait(timeout=45)
    except subprocess.TimeoutExpired:p.kill();p.wait();report['forced_service_shutdown']=True
  log.close()
  if other_log:other_log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/linux-recovery-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'report':'outputs/linux-recovery-checks.json'}))
if __name__=='__main__':main()
