#!/usr/bin/env python3
"""Cua-controlled native task, actual owner console, completion and cancellation."""
import json,os,secrets,socket,subprocess,time,uuid
from client import ROOT,call
from linux_verification import space_name

def main():
 state=ROOT/'work'/('linux-tasks-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 limited=secrets.token_hex(32);(state/'principals.json').write_text(json.dumps({limited:'limited'}));(state/'principals.json').chmod(0o600)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';binary=str(ROOT/'work/linux-example-tasks');saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 report={'state_directory':str(state),'controlled_linux_fixture':True,'checks':{}};log=(state/'service.log').open('w');process=None;task=None
 def launch():
  nonlocal process
  process=subprocess.Popen([binary,'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--spaces-cua',str(ROOT/'work/cua-cli/bin/cua'),'--spaces-home',str(ROOT/'work/cua-spaces'),'--spaces-state',str(ROOT/'work/cua-spaces/sandboxes')],stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:
    if process.poll() is not None:raise RuntimeError('Private service exited')
    time.sleep(.1)
  raise RuntimeError('Service not ready')
 def taskcall(op,**args):return call(op,account_id='native',task_id=task['id'],**args)
 def action(tool,**args):return taskcall('task.action',tool=tool,arguments=args)
 def denied(op,**args):
  try:taskcall(op,**args)
  except RuntimeError:return True
  raise AssertionError('Unexpected success '+op)
 try:
  launch();owner=os.environ['WORKFLOW_TOKEN']
  call('environment.put',id='desktop',kind='linux-space',space={'name':space_name(),'window_title':'CUA Fixture Form'})
  call('account.put',id='native',environment_id='desktop',principals=['limited'],grants={'limited':['task.complete','task.get']})
  value='Task '+uuid.uuid4().hex[:8];expected={'desktop_ui':{'window_title':'CUA Fixture Form','nodes':[{'name':'Name','role':'text_field','value':value}]}}
  task=call('task.create',account_id='native',description='Set the native Name field to the requested value.',expected=expected,max_actions=20)
  task=taskcall('task.start');run=task['run_id'];report['task_id']=task['id'];report['run_id']=run
  first=action('desktop_snapshot');assert not any(n.get('value')==value for n in first['result']['nodes'])
  report['checks']['wrong_outcome_refused']=denied('task.complete',outcome_evidence=first['evidence_ref'])
  before=call('capture.get',account_id='native',run_id=run)
  paused=taskcall('task.takeover',reason='Use the owner console to edit this same native app.');assert paused['task']['state']=='paused'
  node=next(n for n in first['result']['nodes'] if n['name']=='Name')
  report['checks']['agent_mutation_paused']=denied('task.action',tool='desktop_act',arguments={'snapshot_id':first['result']['snapshot_id'],'ref':node['id'],'action':'set_value','value':'must not apply'})
  try:call('capture.action',account_id='native',run_id=run,tool='desktop_act',arguments={'snapshot_id':first['result']['snapshot_id'],'ref':node['id'],'action':'set_value','value':'bypass'})
  except RuntimeError:report['checks']['capture_cannot_bypass_pause']=True
  else:raise AssertionError('Capture bypassed task pause')
  os.environ['WORKFLOW_TOKEN']=limited
  report['checks']['operator_owner_required']=denied('task.operator_action',tool='desktop_snapshot',arguments={})
  report['checks']['completion_artifact_grant_required']=denied('task.complete',outcome_evidence=first['evidence_ref'])
  os.environ['WORKFLOW_TOKEN']=owner
  (ROOT/'work/linux-task-ui-ready.json').write_text(json.dumps({'url':endpoint,'state_directory':str(state),'value':value}))
  (ROOT/'work/linux-task-ui-done').unlink(missing_ok=True)
  print('Task paused; running Cua owner-console edit and Continue',flush=True)
  subprocess.run([str(ROOT/'work/verify-linux-console')],check=True,timeout=160)
  current=taskcall('task.get');assert current['state']=='running' and current['run_id']==run;report['checks']['actual_cua_console_takeover_continue']=True
  after=call('capture.get',account_id='native',run_id=run);assert after['process_id']==before['process_id'];report['checks']['same_native_process']=True
  report['checks']['old_observation_refused']=denied('task.complete',outcome_evidence=first['evidence_ref'])
  fresh=action('desktop_snapshot');assert any(n['name']=='Name' and n['value']==value for n in fresh['result']['nodes'])
  complete=taskcall('task.complete',outcome_evidence=fresh['evidence_ref']);assert complete['state']=='completed';report['completed']=complete
  capture=call('capture.get',account_id='native',run_id=run);assert capture['state']=='completed';report['checks']['completion_drained_capture']=True
  events=call('evidence.search',account_id='native',run_id=run,limit=200)['events'];assert any(e['kind']=='action.end' and e['data'].get('actor')=='operator' and e['data'].get('tool')=='desktop_act' for e in events)
  completed_id=task['id'];task=None
  # Fresh session with one action proves the durable task budget and owned cancellation.
  task=call('task.create',account_id='native',description='Observe once for bounded cancellation.',expected=expected,max_actions=1);task=taskcall('task.start');cancel_run=task['run_id'];action('desktop_snapshot')
  report['checks']['task_action_budget_enforced']=denied('task.action',tool='desktop_snapshot',arguments={})
  canceled=taskcall('task.cancel');assert canceled['state']=='canceled';assert taskcall('task.cancel')['state']=='canceled';task=None
  ended=call('capture.get',account_id='native',run_id=cancel_run);assert ended['state']=='interrupted' and not ended.get('cleanup_error');report['checks']['cancellation_drained_capture']=True
  process.terminate();process.wait(timeout=45);launch()
  persisted=call('task.get',account_id='native',task_id=completed_id);assert persisted['state']=='completed' and persisted['outcome_evidence']==fresh['evidence_ref'];report['checks']['completion_persisted_after_restart']=True
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'task_get','arguments':{'account_id':'native','task_id':completed_id}}}
  mcp=json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True).stdout)['result'];assert not mcp.get('isError');assert json.loads(mcp['content'][0]['text'])['state']=='completed'
  cli=json.loads(subprocess.run([binary,'call','--state',str(state),'--url',endpoint,'task.get'],input=json.dumps({'account_id':'native','task_id':completed_id}),capture_output=True,text=True,check=True).stdout);assert cli['state']=='completed';report['checks']['api_mcp_cli_persistence']=True
  print('Linux native task and console checks passed; running Cua/Go regression',flush=True)
  subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'scripts/verify_fixture.py'),'--broker','--output',str(ROOT/'outputs/linux-task-browser-regression.json')],check=True)
  report['checks']['browser_go_regression']=True;report['status']='passed'
 finally:
  if task:
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();taskcall('task.cancel')
   except Exception as error:report['cleanup_error']=str(error)
  if process and process.poll() is None:
   process.terminate()
   try:process.wait(timeout=45)
   except subprocess.TimeoutExpired:process.kill();process.wait();report['forced_shutdown']=True
  log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/linux-task-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'report':'outputs/linux-task-checks.json'}))
if __name__=='__main__':main()
