#!/usr/bin/env python3
"""Real Cua account disconnection/revocation in an isolated service state.
No real account or provider session revocation is exercised.
"""
import json,os,pathlib,socket,subprocess,time,urllib.request,urllib.error,uuid,threading
ROOT=pathlib.Path(__file__).resolve().parents[1]
def main():
 suffix=uuid.uuid4().hex[:10];state=ROOT/'work'/('accounts-'+suffix);state.mkdir()
 agent_token=uuid.uuid4().hex+uuid.uuid4().hex
 (state/'principals.json').write_text(json.dumps({agent_token:'agent'}));(state/'principals.json').chmod(0o600)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';log=open(state/'service.log','w')
 argv=[str(ROOT/'work/workflow'),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')]
 process=subprocess.Popen(argv,stdout=log,stderr=log)
 def call(op,actor='owner',**args):
  token=agent_token if actor=='agent' else (state/'owner.token').read_text().strip()
  req=urllib.request.Request(endpoint+'/v1/call',data=json.dumps({'operation':op,'arguments':args}).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
  try:
   with urllib.request.urlopen(req,timeout=60) as r:return json.load(r)['result']
  except urllib.error.HTTPError as e:raise RuntimeError(e.read().decode()) from e
 def denied(op,**args):
  try:call(op,**args)
  except RuntimeError:return True
  return False
 def exited(pid):
  for _ in range(60):
   if subprocess.run(['/bin/ps','-p',str(pid),'-o','pid='],capture_output=True).returncode!=0:return True
   time.sleep(.05)
  return False
 try:
  for _ in range(100):
   try:call('capabilities');break
   except (FileNotFoundError,ConnectionError,urllib.error.URLError):time.sleep(.05)
  else:raise RuntimeError('service did not start')
  grants=['account.get','capture.start','capture.action','capture.get','auth.handoff','evidence.search']
  for account in ['a','b']:
   call('environment.put',id='env-'+account,kind='browser',origins=['http://127.0.0.1:7320'])
   call('account.put',id=account,environment_id='env-'+account,principals=['agent'],grants={'agent':grants},expected_identity='fixture-alice',identity_url='http://127.0.0.1:7320/api/whoami',sign_in_url='http://127.0.0.1:7320/private')
  run=call('capture.start',actor='agent',account_id='a')['run_id']
  def action(tool,**args):return call('capture.action',actor='agent',account_id='a',run_id=run,tool=tool,arguments=args)
  action('browser_navigate',url='http://127.0.0.1:7320/private')
  snapshot=action('get_browser_state',snapshot_format='semantic_v2');ref=next(r['ref'] for r in snapshot['result']['refs'] if r['role']=='button' and r['name']=='Sign in as fixture-alice');action('browser_click',ref=ref)
  for _ in range(20):
   try:handoff=call('auth.handoff',actor='agent',account_id='a',run_id=run);break
   except RuntimeError:time.sleep(.1)
  else:raise RuntimeError('fixture sign-in did not settle')
  events=call('evidence.search',actor='agent',account_id='a',run_id=run,kind='auth.handoff')['events'];artifact=events[-1]['protected_artifact'];record=call('capture.get',account_id='a',run_id=run)
  disconnected=call('account.disconnect',account_id='a');assert disconnected['account']['state']=='disconnected' and not disconnected['quiescing'] and not disconnected['account'].get('change_error')
  assert exited(record['process_id']),'owned browser remained after disconnect'
  stopped=call('capture.get',account_id='a',run_id=run);assert stopped['state']=='interrupted' and not stopped.get('cleanup_error')
  assert denied('evidence.search',actor='agent',account_id='a')
  assert denied('capture.start',account_id='a')
  preserved=call('evidence.search',account_id='a',run_id=run,kind='auth.handoff')['events'];assert preserved[-1]['data']['protected_material_deleted'] and not preserved[-1].get('protected_artifact')
  assert not (state/'evidence/raw'/artifact).exists()
  persisted=json.loads((state/'state.json').read_text());assert 'a' not in persisted['sessions']
  reconnected=call('account.reconnect',account_id='a');assert reconnected['account']['state']=='active'
  run=call('capture.start',actor='agent',account_id='a')['run_id'];record=call('capture.get',account_id='a',run_id=run)
  action('browser_navigate',url='http://127.0.0.1:7320/private');assert denied('auth.handoff',actor='agent',account_id='a',run_id=run)
  revoked=call('account.revoke',account_id='a',principal='agent')
  assert not revoked['quiescing'] and 'agent' not in revoked['account']['principals']
  assert exited(record['process_id']) and denied('evidence.search',actor='agent',account_id='a')
  call('evidence.search',actor='agent',account_id='b')
  # Revoke during real Cua preparation, before the browser is published as active.
  attempt={}
  def start_pending():
   try:attempt['result']=call('capture.start',account_id='a')
   except RuntimeError as error:attempt['error']=str(error)
  pending=threading.Thread(target=start_pending);pending.start();preparing=None
  for _ in range(200):
   current=json.loads((state/'state.json').read_text())
   preparing=next((c for c in current['captures'].values() if c['account_id']=='a' and c['state']=='starting'),None)
   if preparing:break
   time.sleep(.01)
  assert preparing,'did not observe real capture preparation'
  final_disconnect=call('account.disconnect',account_id='a');pending.join(timeout=40)
  assert not pending.is_alive() and 'error' in attempt
  initialized=call('capture.get',account_id='a',run_id=preparing['run_id'])
  assert initialized['state']=='failed' and initialized.get('process_id') and not initialized.get('cleanup_error'),initialized
  assert exited(initialized['process_id']) and not final_disconnect['quiescing']
  process.terminate();process.wait(timeout=15);assert process.returncode==0
  process=subprocess.Popen(argv,stdout=log,stderr=log)
  for _ in range(100):
   try:restarted=call('account.get',account_id='a');break
   except (ConnectionError,urllib.error.URLError):time.sleep(.05)
  else:raise RuntimeError('restart did not complete')
  assert 'agent' not in restarted['account']['principals'] and denied('evidence.search',actor='agent',account_id='a')
  report={'controlled_fixture':True,'real_cua_browser':True,'initial_identity':handoff['identity'],'disconnect':disconnected,'capture_cleanup':stopped,'handoff_ciphertext_erased':True,'redacted_evidence_preserved':True,'owned_browser_exit_on_disconnect':True,'reconnect_requires_fresh_handoff':True,'revocation':revoked,'owned_browser_exit_on_revocation':True,'other_account_access_preserved':True,'revocation_survived_restart':True,'disconnect_during_preparation':initialized,'scope':'Local coordinator authority and handoffs only; provider sessions and browser profile files are not deleted.'}
  out=ROOT/'outputs/account-lifecycle-checks.json';out.write_text(json.dumps(report,indent=2));print(json.dumps({'report':str(out),'checks':'passed'},indent=2))
 finally:
  if process.poll() is None:process.terminate();process.wait(timeout=15)
  log.close()
if __name__=='__main__':main()
