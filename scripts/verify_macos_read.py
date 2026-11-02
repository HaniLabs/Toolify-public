#!/usr/bin/env python3
"""Actual TextEdit/Cua/saved-Go verification using an already open disposable document.
Does not launch, quit or save the app. Separate Cua setup changes only the
generated document between product captures, then restores its initial text.
"""
import base64, datetime, hashlib, json, os, pathlib, secrets, socket, subprocess, time, uuid
from client import ROOT, call

TITLE = 'Toolify Read Check.txt'
INITIAL = 'Toolify native document read\nStatus: ready\nItems: 3'
UPDATED = 'Toolify native document read\nStatus: updated\nItems: 7'

def main():
 state=ROOT/'work'/('macos-read-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 agent,limited=[secrets.token_hex(32) for _ in range(2)]
 (state/'principals.json').write_text(json.dumps({agent:'agent',limited:'limited'}));(state/'principals.json').chmod(0o600)
 with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';binary=os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/workflow-macos-read'))
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 report={'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),'state_directory':str(state),'application':'com.apple.TextEdit','test_document':TITLE,'scope':'Actual installed TextEdit with generated disposable text; local macOS read-only saved Go, not arbitrary app certification','binary_sha256':hashlib.sha256(pathlib.Path(binary).read_bytes()).hexdigest(),'status':'running','checks':{}}
 checks=report['checks'];log=(state/'service.log').open('w');process=None;run=None;changed=False;binding=None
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
 def snap():
  for _ in range(5):
   r=api('capture.action',run_id=run,tool='desktop_snapshot',arguments={})
   if not r['result']['truncated']:return r
  raise AssertionError('native snapshot remained truncated')
 def setup_text(binding,text):
  nonlocal changed
  assert run is None, 'Setup requires all product captures closed'
  session='toolify-native-read-setup-'+uuid.uuid4().hex[:12]
  def driver(tool,args):
   p=subprocess.run([str(ROOT/'work/venv/bin/cua-driver'),'call',tool,'--socket',str(pathlib.Path.home()/'Library/Caches/cua-driver/cua-driver.sock')],input=json.dumps({**args,'session':session}),text=True,capture_output=True,check=True,timeout=30)
   return json.loads(p.stdout)
  args={'pid':binding['pid'],'window_id':binding['window_id'],'tree_format':'elements','max_elements':250,'include_screenshot':False}
  try:
   snap=driver('get_window_state',args);assert not snap['truncated'] and snap['window_title']==TITLE
   nodes=[n for n in snap['elements'] if n.get('role')=='AXTextArea'];assert len(nodes)==1 and nodes[0]['value'] in (INITIAL,UPDATED)
   if nodes[0]['value'] != text:
    changed=True
    receipt=driver('set_value',{'pid':binding['pid'],'window_id':binding['window_id'],'element_token':nodes[0]['element_token'],'value':text})
    report.setdefault('test_setup_receipts',[]).append(receipt)
    fresh=driver('get_window_state',args);nodes=[n for n in fresh['elements'] if n.get('role')=='AXTextArea'];assert len(nodes)==1 and nodes[0]['value']==text
  finally:
   assert driver('end_session',{})['active'] is False
 def observe(fields):
  nonlocal run
  start=api('capture.start');run=start['run_id'];binding=start['binding']
  assert start['capabilities']['saved_workflows']
  observed=snap()
  nodes=observed['result']['nodes'];body=[n for n in nodes if n.get('role')=='AXTextArea'];title=[n for n in nodes if n.get('role')=='AXWindow'];assert len(body)==len(title)==1
  values={'body':body[0]['value'],'title':title[0]['label']}
  assert values['title']==TITLE
  if values['body']==UPDATED and 'updated_screenshot' not in report:
   image=api('evidence.artifact',event_ref=observed['images'][0]);assert image['mime_type']=='image/png'
   path=ROOT/'outputs/macos-read-textedit.png';path.write_bytes(base64.b64decode(image['data'],validate=True));report['updated_screenshot']={'path':str(path),'event_ref':image['event_ref']}
  report['last_nodes']=nodes
  ended=api('capture.stop',run_id=run);assert ended['state']=='completed' and not ended.get('cleanup_error');run=None
  return {'input':{'fields':fields},'expected':{k:values[k] for k in fields},'outcome_evidence':observed['evidence_ref']},binding
 def waitjob(job):
  for _ in range(1200):
   j=api('job.get',job_id=job['id'])
   if j['state'] in ['completed','failed','canceled']:return j
   time.sleep(.05)
  raise RuntimeError('job timeout')
 def running(job):
  for _ in range(800):
   j=api('job.get',job_id=job['id'])
   if j.get('capture_run_id') and api('capture.get',run_id=j['capture_run_id'])['state']=='running':return j
   assert j['state'] not in ['completed','failed','canceled'],j
   time.sleep(.025)
  raise RuntimeError('no running capture observed')
 def drained(job):
  capture=api('capture.get',run_id=job['capture_run_id']);assert capture['state'] in ['completed','interrupted'] and not capture.get('cleanup_error'),capture
  private=json.loads((state/'state.json').read_text());assert private['macos_checkpoints'][job['capture_run_id']]['phase']=='closed'
 try:
  launch();owner=os.environ['WORKFLOW_TOKEN']
  policy={'max_calls':1,'fields':[{'key':'body','name':'','role':'AXTextArea','match':'unique-role'},{'key':'title','name':TITLE,'role':'AXWindow','attribute':'label'}]}
  call('environment.put',id='desktop',kind='macos-native',macos={'bundle_id':'com.apple.TextEdit','window_title':TITLE},desktop_policy=policy)
  grants=['workflow.create','workflow.get','workflow.build','workflow.validate','workflow.run','job.get','job.cancel','schedule.create','schedule.get','evidence.artifact']
  call('account.put',id='native',environment_id='desktop',principals=['agent','limited'],grants={'agent':grants,'limited':['workflow.run','workflow.validate','workflow.create','workflow.get']},interactive_operations={'agent':['desktop.read'],'limited':['desktop.read']})
  discovery,binding=observe(['body','title']);assert discovery['expected']['body']==INITIAL
  report['discovery']=discovery;report['binding']=binding;checks['actual_textedit_protected_discovery']=True
  spec={'name':'textedit-read','mode':'interactive','transport':'cua','read_only':True,'timeout_seconds':60,'operations':['desktop.read'],'evidence':[discovery['outcome_evidence']],'source':(ROOT/'examples/macosread/workflow.go').read_text()}
  checks['wrong_policy_refused']=refused('workflow.create',**{**spec,'interactive_policy_sha256':'wrong'})
  checks['application_api_misclassification_refused']=refused('workflow.create',**{**spec,'mode':'application-api','transport':'native'})
  os.environ['WORKFLOW_TOKEN']=limited;checks['discovery_artifact_grant_required']=refused('workflow.create',**spec)
  os.environ['WORKFLOW_TOKEN']=agent;version=api('workflow.create',**spec);vid=version['id'];report['version_id']=vid;api('workflow.build',version_id=vid)
  forged_source=spec['source'].replace('fmt.Println(string(out))', 'fmt.Println(string(out[:len(out)-1])+`,"forged":"yes"}`)')
  no_read_source='package main\nimport "fmt"\nfunc main(){fmt.Println(`'+json.dumps({'body':INITIAL})+'`)}\n'
  rejected_versions=[]
  for label,source in [('forged_go_output',forged_source),('unobserved_go_output',no_read_source)]:
   badversion=api('workflow.create',**{**spec,'name':label,'source':source});api('workflow.build',version_id=badversion['id']);rejected_versions.append((label,badversion['id']))
  os.environ['WORKFLOW_TOKEN']=owner;cases=[observe(keys)[0] for keys in [['body'],['title'],['body','title']]]
  os.environ['WORKFLOW_TOKEN']=limited;checks['validation_artifact_grant_required']=refused('workflow.validate',version_id=vid,cases=cases)
  os.environ['WORKFLOW_TOKEN']=agent
  checks['forged_outcome_refused']=refused('workflow.validate',version_id=vid,cases=[{**c,'expected':{'body':'forged'}} for c in cases])
  checks['discovery_as_validation_refused']=refused('workflow.validate',version_id=vid,cases=[discovery,cases[1]])
  checks['duplicate_input_refused']=refused('workflow.validate',version_id=vid,cases=[cases[0],cases[0]])
  checks['reused_outcome_capture_refused']=refused('workflow.validate',version_id=vid,cases=[cases[0],{**cases[1],'outcome_evidence':cases[0]['outcome_evidence']}])
  for label,badid in rejected_versions:checks[label+'_refused']=refused('workflow.validate',version_id=badid,cases=cases)
  validated=api('workflow.validate',version_id=vid,cases=cases);assert validated['validated'],validated
  assert len(validated['validation'])==3 and all(c['match'] and c['interactive']['calls']=={'desktop.read':1} and len(c['interactive_evidence'])>=2 for c in validated['validation'])
  report['validation']=validated['validation'];checks['three_fresh_cua_go_comparisons']=True
  validation_runs={c['interactive_evidence'][0].split('/')[0] for c in validated['validation']};assert len(validation_runs)==3
  private=json.loads((state/'state.json').read_text());assert all(private['captures'][r]['state']=='completed' and private['macos_checkpoints'][r]['phase']=='closed' for r in validation_runs);checks['comparison_captures_closed']=True
  # Verify that the version reads newly observed content, not its discovery text.
  os.environ['WORKFLOW_TOKEN']=owner;setup_text(binding,UPDATED);updated,new_binding=observe(['body','title']);assert new_binding==binding and updated['expected']['body']==UPDATED;report['updated_observation']=updated
  process.terminate();process.wait(timeout=45);launch();owner=os.environ['WORKFLOW_TOKEN'];os.environ['WORKFLOW_TOKEN']=agent
  job=waitjob(api('workflow.run',version_id=vid,input={'fields':['title','body']}));assert job['state']=='completed' and job['result']['output']==updated['expected'],job
  report['routine_job']=job;checks['changing_text_read_after_restart']=True
  os.environ['WORKFLOW_TOKEN']=owner;drained(job);checks['job_checkpoint_closed']=True
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'workflow_run','arguments':{'account_id':'native','version_id':vid,'input':{'fields':['body']}}}}
  mcp=json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True).stdout)['result'];assert not mcp.get('isError'),mcp
  mcpjob=waitjob(json.loads(mcp['content'][0]['text']));assert mcpjob['state']=='completed' and mcpjob['result']['output']=={'body':UPDATED},mcpjob
  cli=json.loads(subprocess.run([binary,'call','--state',str(state),'--url',endpoint,'job.get'],input=json.dumps({'account_id':'native','job_id':mcpjob['id']}),capture_output=True,text=True,check=True).stdout);assert cli['result']['output']==mcpjob['result']['output'];checks['api_mcp_cli_execution']=True
  os.environ['WORKFLOW_TOKEN']=agent
  schedule=api('schedule.create',version_id=vid,input={'fields':['title']},next=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=2)).isoformat(),interval_seconds=0)
  for _ in range(100):
   schedule=api('schedule.get',schedule_id=schedule['id'])
   if schedule.get('last_job'):break
   time.sleep(.1)
  assert schedule.get('last_job'),schedule
  scheduled=waitjob({'id':schedule['last_job']});assert scheduled['state']=='completed' and scheduled['result']['output']=={'title':TITLE},scheduled;checks['scheduled_execution']=True
  os.environ['WORKFLOW_TOKEN']=owner
  for fields in [['unknown'],['body','body']]:
   bad=waitjob(api('workflow.run',version_id=vid,input={'fields':fields}));assert bad['state']=='failed',bad;drained(bad)
  checks['undeclared_duplicate_fields_refused_and_drained']=True
  pending=running(api('workflow.run',version_id=vid,input={'fields':['body']}))
  checks['live_reservation']=refused('capture.action',run_id=pending['capture_run_id'],tool='desktop_snapshot',arguments={})
  canceled=api('job.cancel',job_id=pending['id']);assert canceled['state']=='canceled';drained(pending);checks['live_cancel_drained']=True
  os.environ['WORKFLOW_TOKEN']=agent
  future=api('schedule.create',version_id=vid,input={'fields':['body']},next=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat(),interval_seconds=0)
  accepted=api('workflow.run',version_id=vid,input={'fields':['title']})
  os.environ['WORKFLOW_TOKEN']=owner;account=api('account.get')['account'];api('account.revoke',principal='agent',expected_revision=account['revision'])
  assert api('job.get',job_id=accepted['id'])['state']=='canceled';assert not api('schedule.get',schedule_id=future['id'])['enabled'];checks['revocation_canceled_job_and_schedule']=True
  os.environ['WORKFLOW_TOKEN']=agent;checks['revoked_execution_refused']=refused('workflow.run',version_id=vid,input={'fields':['body']})
  os.environ['WORKFLOW_TOKEN']=owner;setup_text(binding,INITIAL);restored,after_binding=observe(['body','title']);changed=False;assert after_binding==binding and restored['expected']==discovery['expected'];checks['shared_app_and_test_document_preserved']=True
  report['status']='passed'
 finally:
  if run:
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();api('capture.stop',run_id=run);run=None
   except Exception as e:report['cleanup_error']=str(e)
  if changed and process and process.poll() is None:
   try:setup_text(binding,INITIAL)
   except Exception as e:report['restore_error']=str(e)
  if process and process.poll() is None:
   process.terminate()
   try:process.wait(timeout=45)
   except subprocess.TimeoutExpired:process.kill();process.wait();report['forced_shutdown']=True
  log.close()
  if report['status']!='passed' or report.get('forced_shutdown') or report.get('cleanup_error') or report.get('restore_error'):report['status']='failed'
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/macos-read-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed'
 print(json.dumps({'status':report['status'],'checks':len(checks),'report':'outputs/macos-read-checks.json'}))
if __name__=='__main__':main()
