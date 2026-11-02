#!/usr/bin/env python3
"""Real Cua outcomes, ordinary Go revisions, guarded promotion and rollback.
Private service and loopback fixture only. No source generation or production writes.
"""
import argparse,datetime,importlib.util,json,os,pathlib,secrets,socket,subprocess,threading,time,uuid
from http.server import ThreadingHTTPServer
from client import call,ROOT
from verify_fixture import Browser,wait_job

def port():
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));return sock.getsockname()[1]
def refused(fn,fragment):
 try:fn()
 except RuntimeError as error:
  assert fragment in str(error),(fragment,str(error));return True
 raise AssertionError('Expected refusal: '+fragment)
def main():
 parser=argparse.ArgumentParser();parser.add_argument('--binary',type=pathlib.Path,default=ROOT/'work/workflow-releases');parser.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/workflow-release-checks.json');args=parser.parse_args()
 spec=importlib.util.spec_from_file_location('release_fixture',ROOT/'examples/catalog/server.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 class Handler(module.Handler):
  def log_message(self,*args):pass
 fixture=ThreadingHTTPServer(('127.0.0.1',0),Handler);threading.Thread(target=fixture.serve_forever,daemon=True).start();origin=f'http://127.0.0.1:{fixture.server_port}'
 state=ROOT/'work'/('releases-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700);agent_token=secrets.token_hex(32)
 (state/'principals.json').write_text(json.dumps({agent_token:'agent'}));os.chmod(state/'principals.json',0o600)
 service_port=port();endpoint=f'http://127.0.0.1:{service_port}';log=(state/'service.log').open('w');process=None;browser=None
 previous={k:os.environ.get(k) for k in ('WORKFLOW_URL','WORKFLOW_TOKEN')}
 def start_service():
  nonlocal process
  process=subprocess.Popen([str(args.binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{service_port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:time.sleep(.1)
  raise RuntimeError('Private service unavailable')
 def agent(operation,**kwargs):
  owner=os.environ['WORKFLOW_TOKEN'];os.environ['WORKFLOW_TOKEN']=agent_token
  try:return call(operation,**kwargs)
  finally:os.environ['WORKFLOW_TOKEN']=owner
 def fresh():
  nonlocal browser
  browser=Browser('a');browser.action('browser_navigate',url=origin+'/');run=browser.run
  cases=[browser.search(q) for q in ['green','pen','absent']];browser.stop();browser=None
  return run,cases
 try:
  os.environ['WORKFLOW_URL']=endpoint;start_service()
  rule={'id':'catalog.lookup','url':origin+'/api/catalog','method':'GET','network':'loopback','read_only':True,'auth':False,'query':{'q':{'required':True,'max_bytes':200}},'max_calls':1,'max_response_bytes':65536}
  call('environment.put',id='env',kind='browser',origins=[origin],http_rules=[rule]);call('account.put',id='a',environment_id='env',principals=['agent'])
  browser=Browser('a');discovery=browser.run;browser.action('browser_navigate',url=origin+'/');observations=[browser.search(q) for q in ['blue','notebook']];browser.stop();browser=None
  refs=[observations[0]['outcome_evidence']]
  source=(ROOT/'examples/brokercatalog/workflow.go').read_text().replace('func run() error {','func run() error {\n time.Sleep(2 * time.Second)')
  base={'account_id':'a','name':'catalog','description':'Read-only catalog revisions validated from Cua outcomes','mode':'http','transport':'broker','operations':['catalog.lookup'],'requires_auth':False,'read_only':True,'timeout_seconds':10,'allowed_origins':[origin],'evidence':refs}
  first=call('workflow.create',**base,source=source)
  report={'scope':'controlled read-only Cua/Go release lifecycle','discovery_run':discovery,'private_state':str(state)}
  report['unbuilt_promotion_refused']=refused(lambda:call('workflow.promote',account_id='a',version_id=first['id'],expected_revision=0),'built version')
  first=call('workflow.build',account_id='a',version_id=first['id']);run,cases=fresh();first=call('workflow.validate',account_id='a',version_id=first['id'],cases=cases);assert first['validated']
  r1=call('workflow.promote',account_id='a',version_id=first['id'],expected_revision=0);assert r1['revision']==1
  report['sealed_build_refused']=refused(lambda:call('workflow.build',account_id='a',version_id=first['id']),'sealed')
  report['sealed_validation_refused']=refused(lambda:call('workflow.validate',account_id='a',version_id=first['id'],cases=cases),'sealed')
  print('First Cua-validated version selected and sealed',flush=True)
  broken_source=source.replace('return json.NewEncoder(os.Stdout).Encode(value)','value.TotalStock++\n return json.NewEncoder(os.Stdout).Encode(value)')
  broken=call('workflow.create',**base,source=broken_source,supersedes=first['id']);broken=call('workflow.build',account_id='a',version_id=broken['id']);run,bad_cases=fresh();broken=call('workflow.validate',account_id='a',version_id=broken['id'],cases=bad_cases);assert not broken['validated']
  report['failed_validation_promotion_refused']=refused(lambda:call('workflow.promote',account_id='a',version_id=broken['id'],expected_revision=1),'built version')
  assert call('workflow.resolve',account_id='a',workflow_name='catalog')['version_id']==first['id']
  repaired_source=source.replace('sum := 0','sum := 0\n seen := map[string]bool{}').replace('if item.SKU == "" || item.Stock < 0 {','if item.SKU == "" || item.Stock < 0 || seen[item.SKU] {').replace('sum += item.Stock','seen[item.SKU] = true\n sum += item.Stock')
  repaired=call('workflow.create',**base,source=repaired_source,supersedes=broken['id']);repaired=call('workflow.build',account_id='a',version_id=repaired['id']);fresh_run,new_cases=fresh();repaired=call('workflow.validate',account_id='a',version_id=repaired['id'],cases=new_cases);assert repaired['validated'] and repaired['source_sha256']!=first['source_sha256']
  report['agent_promotion_refused']=refused(lambda:agent('workflow.promote',account_id='a',version_id=repaired['id'],expected_revision=1),'not granted')
  grants={'agent':['workflow.run','workflow.resolve','job.get']}
  call('account.access',account_id='a',principals=['agent'],grants=grants)
  report['named_run_operation_grant_required']=refused(lambda:agent('workflow.run',account_id='a',workflow_name='catalog',input={'query':'blue'}),'not granted')
  call('account.access',account_id='a',principals=['agent'],grants=grants,http_operations={'agent':['catalog.lookup']})
  schedule=call('schedule.create',account_id='a',version_id=first['id'],input={'query':'blue'},next=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat(),interval_seconds=0)
  in_flight=agent('workflow.run',account_id='a',workflow_name='catalog',input={'query':'blue'});assert in_flight['version_id']==first['id']
  r2=call('workflow.promote',account_id='a',version_id=repaired['id'],expected_revision=1);assert r2['revision']==2 and r2['previous_version_id']==first['id']
  in_flight=wait_job('a',in_flight);assert in_flight['state']=='completed' and in_flight['version_id']==first['id'] and in_flight['result']['output']==observations[0]['expected']
  assert call('schedule.get',account_id='a',schedule_id=schedule['id'])['version_id']==first['id']
  report['stale_revision_refused']=refused(lambda:call('workflow.promote',account_id='a',version_id=first['id'],expected_revision=1),'revision changed')
  call('schedule.cancel',account_id='a',schedule_id=schedule['id'])
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'workflow_run','arguments':{'account_id':'a','workflow_name':'catalog','input':{'query':'notebook'}}}}
  env=dict(os.environ,WORKFLOW_TOKEN=agent_token)
  response=json.loads(subprocess.run([str(args.binary),'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,env=env,check=True).stdout)['result'];assert not response.get('isError'),response
  mcp_job=wait_job('a',json.loads(response['content'][0]['text']));assert mcp_job['state']=='completed' and mcp_job['version_id']==repaired['id'] and mcp_job['result']['output']==observations[1]['expected']
  print('Failed replacement refused; repaired version selected; accepted job and schedule stayed pinned',flush=True)
  process.terminate();process.wait(timeout=45);start_service()
  resolved=call('workflow.resolve',account_id='a',workflow_name='catalog');assert resolved==r2
  cli=json.loads(subprocess.run([str(args.binary),'call','--state',str(state),'--url',endpoint,'workflow.resolve'],input=json.dumps({'account_id':'a','workflow_name':'catalog'}),capture_output=True,text=True,check=True).stdout)
  assert cli['version_id']==repaired['id']
  r3=call('workflow.promote',account_id='a',version_id=first['id'],expected_revision=2);assert r3['revision']==3
  rollback=wait_job('a',agent('workflow.run',account_id='a',workflow_name='catalog',input={'query':'blue'}));assert rollback['state']=='completed' and rollback['version_id']==first['id']
  listing=call('workflow.list',account_id='a')['items'];assert sum(bool(v.get('selected')) for v in listing)==1 and next(v for v in listing if v.get('selected'))['id']==first['id']
  report.update(status='passed',first_version=first,failed_version=broken,repaired_version=repaired,releases=[r1,r2,r3],first_validation_cases=cases,repair_validation_cases=new_cases,repair_validation_run=fresh_run,pinned_job=in_flight,pinned_schedule=schedule,mcp_job=mcp_job,rollback_job=rollback,restart_release=resolved,cli_release=cli,selected_summary_verified=True)
  process.terminate();process.wait(timeout=45);assert 'DATA RACE' not in (state/'service.log').read_text();report['race_detector_reported_errors']=False
  args.output.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'status':'passed','report':str(args.output),'release_revisions':[r1['revision'],r2['revision'],r3['revision']],'fresh_repair_cases':len(new_cases),'rollback_job':rollback['state']},indent=2))
 finally:
  if browser:
   try:browser.stop()
   except Exception:pass
  if process is not None and process.poll() is None:process.terminate();process.wait(timeout=45)
  fixture.shutdown();fixture.server_close();log.close()
  for k,v in previous.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
if __name__=='__main__':main()
