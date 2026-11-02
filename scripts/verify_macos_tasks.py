#!/usr/bin/env python3
"""Cua-controlled native task, actual owner console, completion and cancellation."""
import json,os,pathlib,secrets,socket,subprocess,time,uuid
from client import ROOT,call

def main():
 state=ROOT/'work'/('macos-tasks-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 limited,agent=[secrets.token_hex(32) for _ in range(2)];(state/'principals.json').write_text(json.dumps({limited:'limited',agent:'agent'}));(state/'principals.json').chmod(0o600)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';binary=os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/workflow-macos-tasks'));saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 report={'state_directory':str(state),'controlled_macos_fixture':True,'checks':{}};log=(state/'service.log').open('w');process=None;task=None
 def launch():
  nonlocal process
  process=subprocess.Popen([binary,'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--native-socket',str(pathlib.Path.home()/'Library/Caches/cua-driver/cua-driver.sock')],stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:
    if process.poll() is not None:raise RuntimeError('Private service exited')
    time.sleep(.1)
  raise RuntimeError('Service not ready')
 def taskcall(op,**args):return call(op,account_id='native',task_id=task['id'],**args)
 def action(tool,**args):return taskcall('task.action',tool=tool,arguments=args)
 def complete_snapshot():
  for _ in range(5):
   snap=action('desktop_snapshot')
   if not snap['result']['truncated']:return snap
   report['truncated_observations_retried']=report.get('truncated_observations_retried',0)+1
   time.sleep(.2)
  raise AssertionError('No non-truncated task observation after five bounded attempts')
 def denied(op,**args):
  try:taskcall(op,**args)
  except RuntimeError:return True
  raise AssertionError('Unexpected success '+op)
 try:
  launch();owner=os.environ['WORKFLOW_TOKEN']
  call('environment.put',id='desktop',kind='macos-native',macos={'bundle_id':'org.workflow.NativeFixture','window_title':'Workflow Native Catalog'})
  call('account.put',id='native',environment_id='desktop',principals=['limited','agent'],grants={'limited':['task.complete','task.get','task.action','task.continue'],'agent':['task.create','task.start','task.get','task.action','task.complete','task.cancel','capture.get','evidence.artifact','evidence.search']})
  value='Task '+uuid.uuid4().hex[:8];expected={'desktop_ui':{'window_title':'Workflow Native Catalog','nodes':[{'name':'Search products','role':'AXTextField','value':value},{'name':'Result','role':'AXStaticText','value':json.dumps({'items':[],'query':value,'total_stock':0},sort_keys=True,separators=(',',':'))}]}}
  task=call('task.create',account_id='native',description='Search the native catalog for the requested value.',expected=expected,max_actions=20)
  task=taskcall('task.start');run=task['run_id'];report['task_id']=task['id'];report['run_id']=run
  first=action('desktop_snapshot');assert not any(n.get('value')==value for n in first['result']['nodes'])
  report['checks']['wrong_outcome_refused']=denied('task.complete',outcome_evidence=first['evidence_ref'])
  before=call('capture.get',account_id='native',run_id=run)
  paused=taskcall('task.takeover',reason='Use the owner console to edit this same native app.');assert paused['task']['state']=='paused'
  node=next(n for n in first['result']['nodes'] if n.get('label')=='Search products')
  report['checks']['agent_mutation_paused']=denied('task.action',tool='desktop_act',arguments={'snapshot_id':first['result']['snapshot_id'],'ref':node['element_token'],'action':'set_value','value':'must not apply'})
  try:call('capture.action',account_id='native',run_id=run,tool='desktop_act',arguments={'snapshot_id':first['result']['snapshot_id'],'ref':node['element_token'],'action':'set_value','value':'bypass'})
  except RuntimeError:report['checks']['capture_cannot_bypass_pause']=True
  else:raise AssertionError('Capture bypassed task pause')
  os.environ['WORKFLOW_TOKEN']=limited
  report['checks']['operator_owner_required']=denied('task.operator_action',tool='desktop_snapshot',arguments={})
  report['checks']['action_artifact_grant_required']=denied('task.action',tool='desktop_snapshot',arguments={})
  report['checks']['continue_artifact_grant_required']=denied('task.continue')
  report['checks']['completion_artifact_grant_required']=denied('task.complete',outcome_evidence=first['evidence_ref'])
  os.environ['WORKFLOW_TOKEN']=owner
  (ROOT/'work/macos-task-ui-ready.json').write_text(json.dumps({'url':endpoint,'state_directory':str(state),'value':value}))
  (ROOT/'work/macos-task-ui-done').unlink(missing_ok=True)
  print('Task paused; running Cua owner-console edit and Continue',flush=True)
  subprocess.run([str(ROOT/'work/verify-macos-console')],check=True,timeout=160)
  current=taskcall('task.get');assert current['state']=='running' and current['run_id']==run;report['checks']['actual_cua_console_takeover_continue']=True
  after=call('capture.get',account_id='native',run_id=run);assert after['process_id']==before['process_id'];report['checks']['same_native_process']=True
  report['checks']['old_observation_refused']=denied('task.complete',outcome_evidence=first['evidence_ref'])
  os.environ['WORKFLOW_TOKEN']=agent
  fresh=complete_snapshot();assert any(n.get('label')=='Search products' and n['value']==value for n in fresh['result']['nodes'])
  complete=taskcall('task.complete',outcome_evidence=fresh['evidence_ref']);assert complete['state']=='completed';report['completed']=complete
  capture=call('capture.get',account_id='native',run_id=run);assert capture['state']=='completed';report['checks']['completion_drained_capture']=True
  events=call('evidence.search',account_id='native',run_id=run,limit=200)['events'];assert any(e['kind']=='action.end' and e['data'].get('actor')=='operator' and e['data'].get('tool')=='desktop_act' for e in events)
  completed_id=task['id'];task=None
  # A second input checks an actual nonempty catalog result, not only text entry.
  second_value=json.dumps({'items':[{'name':'red notebook','stock':3}],'query':'red','total_stock':3},sort_keys=True,separators=(',',':'))
  second_expected={'desktop_ui':{'window_title':'Workflow Native Catalog','nodes':[{'name':'Result','role':'AXStaticText','value':second_value}]}}
  task=call('task.create',account_id='native',description='Look up red products and verify the catalog result.',expected=second_expected,max_actions=20);task=taskcall('task.start')
  observed=complete_snapshot();node=next(n for n in observed['result']['nodes'] if n.get('label')=='Search products')
  action('desktop_act',snapshot_id=observed['result']['snapshot_id'],ref=node['element_token'],action='set_value',value='red')
  observed=complete_snapshot();node=next(n for n in observed['result']['nodes'] if n.get('label')=='Lookup')
  delivery=action('desktop_act',snapshot_id=observed['result']['snapshot_id'],ref=node['element_token'],action='press')
  assert delivery['result']['dispatched'] and not delivery['result']['outcome_verified']
  observed=complete_snapshot();assert taskcall('task.complete',outcome_evidence=observed['evidence_ref'])['state']=='completed';task=None
  report['checks']['changed_input_business_result']=True
  # Fresh session with one action proves the durable task budget and owned cancellation.
  task=call('task.create',account_id='native',description='Observe once for bounded cancellation.',expected=expected,max_actions=1);task=taskcall('task.start');cancel_run=task['run_id'];action('desktop_snapshot')
  report['checks']['task_action_budget_enforced']=denied('task.action',tool='desktop_snapshot',arguments={})
  canceled=taskcall('task.cancel');assert canceled['state']=='canceled';assert taskcall('task.cancel')['state']=='canceled';task=None
  ended=call('capture.get',account_id='native',run_id=cancel_run);assert ended['state']=='interrupted' and not ended.get('cleanup_error');report['checks']['cancellation_drained_capture']=True
  os.environ['WORKFLOW_TOKEN']=owner
  task=call('task.create',account_id='native',description='Observe native disconnect cleanup.',expected=expected,max_actions=10);task=taskcall('task.start');disconnected_run=task['run_id']
  call('account.disconnect',account_id='native');task=None
  ended=call('capture.get',account_id='native',run_id=disconnected_run);assert ended['state']=='interrupted' and not ended.get('cleanup_error');report['checks']['disconnect_drained_native_task']=True
  call('account.reconnect',account_id='native')
  process.terminate();process.wait(timeout=45);launch()
  persisted=call('task.get',account_id='native',task_id=completed_id);assert persisted['state']=='completed' and persisted['outcome_evidence']==fresh['evidence_ref'];report['checks']['completion_persisted_after_restart']=True
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'task_get','arguments':{'account_id':'native','task_id':completed_id}}}
  mcp=json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True).stdout)['result'];assert not mcp.get('isError');assert json.loads(mcp['content'][0]['text'])['state']=='completed'
  cli=json.loads(subprocess.run([binary,'call','--state',str(state),'--url',endpoint,'task.get'],input=json.dumps({'account_id':'native','task_id':completed_id}),capture_output=True,text=True,check=True).stdout);assert cli['state']=='completed';report['checks']['api_mcp_cli_persistence']=True
  print('macOS native task and console checks passed; running Cua/Go regression',flush=True)
  subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'scripts/verify_fixture.py'),'--broker','--output',str(ROOT/'outputs/macos-task-browser-regression.json')],check=True)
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
  (ROOT/'outputs/macos-task-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'report':'outputs/macos-task-checks.json'}))
if __name__=='__main__':main()
