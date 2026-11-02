#!/usr/bin/env python3
"""Real task/takeover and shutdown verification using a private service instance."""
import json,os,pathlib,socket,subprocess,time,urllib.request,urllib.error,uuid
ROOT=pathlib.Path(__file__).resolve().parents[1]
def main():
 suffix=uuid.uuid4().hex[:10];state=ROOT/'work'/('lifecycle-'+suffix);state.mkdir()
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';log=open(state/'service.log','w')
 argv=[str(ROOT/'work/workflow'),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')]
 process=subprocess.Popen(argv,stdout=log,stderr=log)
 def call(op,**args):
  token=(state/'owner.token').read_text().strip();req=urllib.request.Request(endpoint+'/v1/call',data=json.dumps({'operation':op,'arguments':args}).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
  try:
   with urllib.request.urlopen(req,timeout=60) as r:return json.load(r)['result']
  except urllib.error.HTTPError as e:raise RuntimeError(e.read().decode()) from e
 try:
  for _ in range(100):
   try:call('capabilities');break
   except (FileNotFoundError,ConnectionError,urllib.error.URLError):time.sleep(.05)
  else:raise RuntimeError('service did not start')
  second=subprocess.run(argv,capture_output=True,text=True,timeout=10);assert second.returncode!=0 and 'already owned' in second.stderr
  account='task-reader';call('environment.put',id='task-browser',kind='browser',origins=['http://127.0.0.1:7320']);call('account.put',id=account,environment_id='task-browser')
  expected={'query':'green','items':[{'sku':'F-301','name':'Green folder','stock':12}],'total_stock':12}
  task=call('task.create',account_id=account,description='Find green products in the catalog and report stock.',expected=expected,max_actions=30);task=call('task.start',account_id=account,task_id=task['id']);task_id=task['id'];run=task['run_id']
  def action(tool,**args):return call('task.action',account_id=account,task_id=task_id,tool=tool,arguments=args)
  def snap():return action('get_browser_state',snapshot_format='semantic_v2')
  action('browser_navigate',url='http://127.0.0.1:7320/');paused=call('task.takeover',account_id=account,task_id=task_id,reason='Controlled user takeover test');assert paused['task']['state']=='paused'
  rejected=False
  try:call('capture.action',account_id=account,run_id=run,tool='browser_navigate',arguments={'url':'http://127.0.0.1:7320/'})
  except RuntimeError as e:rejected='not running' in str(e)
  assert rejected
  resumed=call('task.continue',account_id=account,task_id=task_id);assert resumed['state']=='running' and resumed['run_id']==run
  snapshot=snap();ref=next(r['ref'] for r in snapshot['result']['refs'] if r['role']=='textbox' and r['name']=='Search products');action('browser_type',ref=ref,text='green',replace=True)
  snapshot=snap();ref=next(r['ref'] for r in snapshot['result']['refs'] if r['role']=='button' and r['name']=='Search');action('browser_click',ref=ref)
  for _ in range(20):
   snapshot=snap()
   if any(isinstance(r.get('name'),str) and r['name'].startswith('{') and json.loads(r['name'])==expected for r in snapshot['result']['content_refs']):break
   time.sleep(.1)
  else:raise RuntimeError('Expected visible result did not arrive')
  completed=call('task.complete',account_id=account,task_id=task_id,outcome_evidence=snapshot['evidence_ref']);assert completed['state']=='completed';capture=call('capture.get',account_id=account,run_id=run);assert capture['state']=='completed'
  # An unfinished second assignment must not become completed when SIGTERM arrives.
  task2=call('task.create',account_id=account,description='Remain open for shutdown verification.',expected=expected);task2=call('task.start',account_id=account,task_id=task2['id'])
  process.terminate();process.wait(timeout=15);assert process.returncode==0
  persisted=json.loads((state/'state.json').read_text());interrupted=persisted['tasks'][task2['id']];assert interrupted['state']=='interrupted';last=persisted['captures'][task2['run_id']];assert last['state']=='interrupted'
  browser_exited=False
  for _ in range(60):
   if subprocess.run(['/bin/ps','-p',str(last['process_id']),'-o','pid='],capture_output=True).returncode!=0:browser_exited=True;break
   time.sleep(.05)
  assert browser_exited,'owned browser survived graceful service shutdown'
  # Reacquire the same state directory after a clean shutdown.
  process=subprocess.Popen(argv,stdout=log,stderr=log)
  for _ in range(100):
   try:check=call('task.get',account_id=account,task_id=task_id);break
   except (ConnectionError,urllib.error.URLError):time.sleep(.05)
  else:raise RuntimeError('restart did not acquire state')
  assert check['state']=='completed';restarted=call('task.get',account_id=account,task_id=task2['id']);assert restarted['state']=='interrupted'
  report={'real_cua_browser':True,'controlled_fixture':True,'exclusive_state_lock':True,'completed_task':completed,'completed_capture':capture,'takeover_mutation_denied':rejected,'same_session_resumed':True,'interrupted_task':interrupted,'interrupted_capture':last,'clean_shutdown_exit':0,'owned_browser_exited':browser_exited,'restart_preserved_states':True,'private_service_state':str(state)}
  path=ROOT/'outputs/lifecycle-task-checks.json';path.write_text(json.dumps(report,indent=2));print(json.dumps({'report':str(path),'completed_task':task_id,'interrupted_task':task2['id'],'lock_and_restart':'passed'},indent=2))
 finally:
  if process.poll() is None:process.terminate();process.wait(timeout=15)
  log.close()
if __name__=='__main__':main()
