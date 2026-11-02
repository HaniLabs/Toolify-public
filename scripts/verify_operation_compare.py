#!/usr/bin/env python3
"""Private real Cua captures, cross-capture discovery and existing agent-authored Go.
The loopback fixture and service are owned by this invocation. No production claims.
"""
import argparse,hashlib,json,os,pathlib,socket,subprocess,time,urllib.error,urllib.request,uuid
from client import ROOT,call
from verify_fixture import Browser,wait_job

def port():
 with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
def main():
 p=argparse.ArgumentParser();p.add_argument('--binary',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/operation-compare-cua.json');args=p.parse_args();binary=args.binary.resolve()
 state=ROOT/'work'/('operation-compare-'+uuid.uuid4().hex[:8]);state.mkdir(mode=0o700)
 fixture_port=port();service_port=port();origin=f'http://127.0.0.1:{fixture_port}';endpoint=f'http://127.0.0.1:{service_port}'
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 log=(state/'service.log').open('w');flog=(state/'fixture.log').open('w');process=None;fixture=None
 report={'status':'running','controlled_fixture':True,'synthetic':False,'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'checks':{},'scope':'Actual local Cua/CDP captures and existing agent-authored Go against controlled public lookup IDs. Comparison remains observational; no generic causal, native or production-provider claim.'};checks=report['checks']
 def launch():
  nonlocal process
  process=subprocess.Popen([str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{service_port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],cwd=ROOT,stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except (OSError,RuntimeError):assert process.poll() is None;time.sleep(.1)
  raise RuntimeError('Private service unavailable')
 class ChainBrowser(Browser):
  def navigate(self,path='/'):return self.action('browser_navigate',url=origin+path)
 def denied(op,**kw):
  try:call(op,**kw)
  except RuntimeError:return
  raise AssertionError(op+' unexpectedly admitted')
 try:
  fixture=subprocess.Popen([str(ROOT/'work/venv/bin/python'),'-c',"import runpy,sys; m=runpy.run_path(sys.argv[1]); m['ThreadingHTTPServer'](('127.0.0.1',int(sys.argv[2])),m['Handler']).serve_forever()",str(ROOT/'examples/lookupchain/server.py'),str(fixture_port)],stdout=flog,stderr=flog)
  for _ in range(100):
   try:
    with urllib.request.urlopen(origin,timeout=1) as r:assert r.status==200
    break
   except OSError:assert fixture.poll() is None;time.sleep(.1)
  else:raise RuntimeError('Fixture unavailable')
  launch()
  rules=[{'id':'catalog.select','url':origin+'/api/select','method':'GET','network':'loopback','auth':False,'read_only':True,'query':{'q':{'required':True,'max_bytes':100}},'max_calls':1,'max_response_bytes':4096},{'id':'catalog.result','url':origin+'/api/result','method':'GET','network':'loopback','auth':False,'read_only':True,'query':{'selection_id':{'required':True,'max_bytes':34,'pattern':'selection-[a-f0-9]{24}'}},'max_calls':1,'max_response_bytes':65536}]
  call('environment.put',id='compare-env',kind='browser',origins=[origin],http_rules=rules);call('account.put',id='compare',environment_id='compare-env',principals=['reader'])
  runs=[];observed=[]
  for query in ['blue','blue','green']:
   browser=ChainBrowser('compare')
   try:
    browser.navigate();observed.append(browser.search(query))
    if runs:denied('operations.compare',account_id='compare',run_ids=[runs[0],browser.run]);checks['active_capture_refused']=True
   finally:closed=browser.stop()
   assert closed['state']=='completed';runs.append(browser.run)
  result=call('operations.compare',account_id='compare',run_ids=runs);comparison=result['comparison'];report.update(run_ids=runs,observed=observed,comparison=result)
  assert len(comparison['operations'])==2
  prepare=next(x for x in comparison['operations'] if x['endpoint']==origin+'/api/select');q=next(f for f in prepare['fields'] if f['path']=='/q/0')
  assert q['observed_pattern']=='differs_between_captures' and q['equal_observed_value_sets']==[runs[:2],runs[2:]];checks['repeated_and_changed_input_observations']=True
  target=next(x for x in comparison['operations'] if x['endpoint']==origin+'/api/result');field=next(f for f in target['fields'] if f['path']=='/selection_id/0')
  assert field['equal_observed_value_sets']==[[r] for r in runs];checks['fresh_dynamic_values_differ_across_captures']=True
  dependencies=comparison['dependency_comparisons'];assert len(dependencies)==1 and dependencies[0]['status']=='inferred' and len(dependencies[0]['runs'])==3
  refs=set()
  for run in dependencies[0]['runs']:
   for match in run['observation']['matches']:
    evidence=[v for k,v in match.items() if k.endswith('_evidence')];assert all(v.startswith(run['run_id']+'/') for v in evidence);refs.update(evidence)
  checks['dependencies_recur_without_cross_capture_links']=True
  assert all(r['state']=='completed' and r['coverage_status']=='reported' and r['events_analyzed']>0 and r['bytes_analyzed']<=2<<20 for r in result['runs']);checks['completed_capture_coverage_and_budgets']=True
  assert 'selection-' not in json.dumps(comparison) and 'blue' not in json.dumps(comparison) and 'green' not in json.dumps(comparison);checks['comparison_omits_scalar_values']=True
  req={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'operations_compare','arguments':{'account_id':'compare','run_ids':runs}}}
  response=subprocess.run([str(binary),'mcp','--url',endpoint],input=json.dumps(req)+'\n',capture_output=True,text=True,check=True,timeout=30);mcp=json.loads(response.stdout)['result'];assert not mcp.get('isError') and json.loads(mcp['content'][0]['text'])==result;checks['mcp_comparison_matches_api']=True
  response=subprocess.run([str(binary),'call','--url',endpoint,'operations.compare'],input=json.dumps({'account_id':'compare','run_ids':runs}),capture_output=True,text=True,check=True,timeout=30);assert json.loads(response.stdout)==result;checks['cli_comparison_matches_api']=True
  version=call('workflow.create',account_id='compare',name='compared-lookup',description='Fetch a fresh selection ID for each lookup, based on repeated captured dependencies',mode='http',read_only=True,requires_auth=False,transport='broker',operations=['catalog.select','catalog.result'],timeout_seconds=10,source=(ROOT/'examples/lookupchain/workflow.go').read_text(),evidence=sorted(refs),allowed_origins=[origin]);version=call('workflow.build',account_id='compare',version_id=version['id'])
  browser=ChainBrowser('compare')
  try:browser.navigate();cases=[browser.search(q) for q in ['notebook','pen','absent']]
  finally:browser.stop()
  version=call('workflow.validate',account_id='compare',version_id=version['id'],cases=cases);assert version['validated'];checks['three_fresh_go_outcome_comparisons']=True;report['version']=version
  discovered=call('operations.discover',account_id='compare',run_id=runs[0]);stale=next(c for c in discovered['candidates'] if c['endpoint']==origin+'/api/result')['observed_parameters']['selection_id'][0]
  with urllib.request.urlopen(urllib.request.Request(origin+'/fixture/expire',data=b'')) as r:assert json.load(r)['expired']
  try:urllib.request.urlopen(origin+'/api/result?selection_id='+stale)
  except urllib.error.HTTPError as error:assert error.code==410
  else:raise AssertionError('Recorded prerequisite survived expiry')
  checks['recorded_prerequisite_refused_after_expiry']=True
  job=wait_job('compare',call('workflow.run',account_id='compare',version_id=version['id'],input={'query':'blue'}));assert job['state']=='completed' and job['result']['output']==observed[0]['expected'] and job['result']['broker']['calls']=={'catalog.select':1,'catalog.result':1};checks['saved_go_renews_prerequisite_after_expiry']=True;report['execution']=job
  call('environment.put',id='foreign-env',kind='browser',origins=[origin]);call('account.put',id='foreign',environment_id='foreign-env')
  denied('operations.compare',account_id='foreign',run_ids=runs);checks['foreign_capture_refused']=True
  token=state/'reader.token';subprocess.run([str(binary),'token-create','--state',str(state),'--url',endpoint,'--principal','reader','--out',str(token)],capture_output=True,text=True,check=True)
  owner=os.environ['WORKFLOW_TOKEN'];os.environ['WORKFLOW_TOKEN']=token.read_text().strip()
  try:assert call('operations.compare',account_id='compare',run_ids=runs)==result
  finally:os.environ['WORKFLOW_TOKEN']=owner
  call('account.access',account_id='compare',principals=['reader'],grants={'reader':['operations.discover']})
  os.environ['WORKFLOW_TOKEN']=token.read_text().strip()
  try:denied('operations.compare',account_id='compare',run_ids=runs)
  finally:os.environ['WORKFLOW_TOKEN']=owner
  checks['delegation_and_explicit_grant_refusal']=True
  process.terminate();process.wait(45);launch();assert call('operations.compare',account_id='compare',run_ids=runs)==result;checks['comparison_preserved_after_restart']=True
  call('evidence.delete',account_id='compare',run_id=runs[1]);after=call('operations.compare',account_id='compare',run_ids=runs)
  assert after['runs'][1]['events_analyzed']==0 and all(runs[1] in op['not_observed_in_runs'] for op in after['comparison']['operations']);checks['deleted_evidence_reported_as_unobserved']=True
  report['status']='passed'
 finally:
  for child in [process,fixture]:
   if child and child.poll() is None:child.terminate();child.wait(45)
  log.close();flog.close()
  if report['status']!='passed':report['status']='failed'
  report['race_detector_reported_errors']='DATA RACE' in (state/'service.log').read_text()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed' and not report['race_detector_reported_errors'];print(json.dumps({'status':report['status'],'checks':len(checks),'runs':len(runs),'fresh_cases':len(cases)}))
if __name__=='__main__':main()
