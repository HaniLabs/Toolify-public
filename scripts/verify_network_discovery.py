#!/usr/bin/env python3
"""Real Android HTTP dependency discovery, multi-step Go and expiring identifiers."""
import asyncio,base64,copy,datetime,hashlib,json,os,pathlib,shutil,signal,socket,subprocess,uuid,xml.etree.ElementTree as ET
from verify_android_apps import LocalService,seed_environment
from verify_android_workflows import POLICY,node
from verify_http_capture import SECRET,assert_closed
from network_chain_fixture import Origin
import urllib.request,urllib.error,urllib.parse
from client import ROOT
PACKAGE='org.workflow.chainfixture';APK=ROOT/'work/android/chain-fixture/input-fixture.apk';BINARY=ROOT/'work/workflow-network-discovery'
class NetworkService(LocalService):
 async def start(self):
  self.process=subprocess.Popen([str(self.binary),'serve','--state',str(self.root),'--addr',f'127.0.0.1:{self.port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--android-python',str(ROOT/'work/android/venv/bin/python'),'--android-bridge',str(ROOT/'integrations/android/bridge.py'),'--http-network-python',str(ROOT/'work/mitmproxy/venv/bin/python'),'--http-network-helper',str(ROOT/'integrations/network/mitm_capture.py')],stdout=self.log,stderr=self.log)
  for _ in range(100):
   try:self.token=(self.root/'owner.token').read_text().strip();await self.call('capabilities');return
   except Exception:
    if self.process.poll() is not None:raise RuntimeError('private service exited')
    await asyncio.sleep(.1)
  raise RuntimeError('private service not ready')
async def main():
 os.umask(0o077);state=ROOT/'work'/('network-discovery-'+uuid.uuid4().hex[:10]);state.mkdir();s=NetworkService(state/'product','',binary=BINARY,request_timeout=905);origin=Origin();run=None;homes=[];account='device'
 with socket.socket() as probe:probe.bind(('127.0.0.1',0));port=probe.getsockname()[1]
 proxy={'kind':'http','address':'10.0.2.2:'+str(port)};config={'origins':['http://10.0.2.2:7345'],'emulator_host_alias':True,'disruptive_proxy_assurance':True};policy=copy.deepcopy(POLICY);policy['read_only_assurance']='Reset changes local query only. Search performs one read-only GET against the controlled local catalog.'
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','state_directory':str(state),'binary_sha256':hashlib.sha256(BINARY.read_bytes()).hexdigest(),'scope':'Controlled Android HTTP discovery and fresh protected UI validation of brokered Go; normal runs do not start an emulator','checks':{}};checks=report['checks']
 async def call(op,**kw):return await s.call(op,account_id=account,**kw)
 async def action(tool,**kw):return await call('capture.action',run_id=run,tool=tool,arguments=kw)
 async def observe():
  for attempt in range(3):
   try:v=await action('android_snapshot');break
   except RuntimeError:
    if attempt==2:raise
    report['snapshot_retries']=report.get('snapshot_retries',0)+1;await asyncio.sleep(2)
  assert v['result']['interaction_available'];raw=await call('evidence.artifact',event_ref=v['artifacts'][0]);return v,ET.fromstring(raw['text'])
 async def tap(label):
  v,tree=await observe();return await action('android_tap',snapshot_id=v['result']['snapshot_id'],ref=node(tree,label).get('workflow-ref'))
 async def search(query):
  await tap('Reset query');await tap('Catalog query');v,tree=await observe();await action('android_type',snapshot_id=v['result']['snapshot_id'],ref=node(tree,'Catalog query').get('workflow-ref'),text=query);await tap('Search catalog')
  for _ in range(5):
   v,tree=await observe();text=node(tree,'Catalog result').get('text')
   if text!='Loading':break
   await asyncio.sleep(1)
  value=json.loads(text);assert value['query']==query;return {'input':{'query':query},'expected':value,'outcome_evidence':v['evidence_ref']}
 async def rows(rid):return (await call('evidence.search',run_id=rid,kind='network.http.flow',limit=200))['events']
 async def match_network(rid,expected):
  found=[]
  for event in await rows(rid):
   raw=await call('evidence.network',event_ref=rid+'/'+event['id']);assert hashlib.sha256(raw['text'].encode()).hexdigest()==event['data']['sha256'];value=json.loads(raw['text'])
   if value['response'] and value['response'].get('body_base64'):
    body=json.loads(base64.b64decode(value['response']['body_base64']))
    if body==expected:found.append(event)
   assert 'process_id' not in event;assert all(link['status']=='inferred' for link in event.get('links',[]));assert SECRET not in json.dumps(event)
  assert found,'Missing network/UI comparison';return found[-1]
 async def start():
  nonlocal run
  result=await call('capture.start');run=result['run_id'];assert bool(result['capabilities']['http_capture'])==(account=='device');await asyncio.sleep(30);await action('android_launch');return result
 async def stop():
  nonlocal run
  rid=run;await call('capture.stop',run_id=rid);record=await call('capture.get',run_id=rid);assert record['state']=='completed' and not record.get('cleanup_error')
  if account=='device':assert record['http_observer']['closed'] and record['coverage']['modules']['http-proxy']=='captured';assert_closed('127.0.0.1:'+str(port))
  run=None;return record
 async def discover(query):
  print('Fresh protected network UI: '+query,flush=True);await start();case=await search(query);await match_network(run,case['expected']);await stop();return case
 try:
  await s.start();caps=await s.call('capabilities');assert caps['http_network_capture']['saved_http_workflows'];checks['capability_advertised']=True
  digest=hashlib.sha256(APK.read_bytes()).hexdigest();await s.call('android.app.import',source_path=str(APK),sha256=digest,package=PACKAGE)
  rule={'id':'catalog.select','url':'http://127.0.0.1:7345/api/select','method':'GET','network':'loopback','read_only':True,'query':{'q':{'required':True,'max_bytes':100}},'max_calls':1,'max_response_bytes':65536}
  second=dict(rule,id='catalog.result',url='http://127.0.0.1:7345/api/result',query={'selection_id':{'required':True,'max_bytes':34,'pattern':'selection-[0-9a-f]{24}'}})
  await s.call('environment.put',id='device',kind='android-emulator',android_package=PACKAGE,android_apk_sha256=digest,android_http_proxy=proxy,android_http_capture=config,android_policy=policy,origins=['http://127.0.0.1:7345'],http_rules=[rule,second])
  await s.call('account.put',id='device',environment_id='device',principals=['reader'],grants={'reader':['workflow.create','workflow.run','job.get','evidence.artifact']});homes.append(seed_environment(s.root,'device'))
  print('Discovering Android HTTP operation with Cua',flush=True);await start();first_run=run;discovery=await search('tea');sample=await match_network(run,discovery['expected']);ref=run+'/'+sample['id'];discovery=await search('coffee');await match_network(run,discovery['expected']);flow_refs=[run+'/'+e['id'] for e in await rows(run)];report['discovery_capture']=await stop()
  await s.reject('operations.network.discover',token=s.reader,account_id=account,run_id=first_run)
  analysis=await call('operations.network.discover',run_id=first_run);report['operation_discovery']=analysis;deps=analysis['analysis']['dependency_candidates'];assert len(deps)==1 and deps[0]['status']=='inferred' and deps[0]['distinct_values']==2 and len(deps[0]['matches'])==2;assert deps[0]['source_body_path']=='/selection_id' and deps[0]['target_location']=='query' and deps[0]['target_path']=='/selection_id/0';assert len(analysis['analysis']['candidates'])==2;assert SECRET not in json.dumps(analysis);assert all(identifier not in json.dumps(analysis) for identifier in origin.selections);checks['real_changed_input_dependencies_without_values_or_headers']=True
  spec={'name':'android-http-catalog','mode':'http','transport':'broker','read_only':True,'timeout_seconds':15,'allowed_origins':['http://127.0.0.1:7345'],'operations':['catalog.select','catalog.result'],'evidence':[discovery['outcome_evidence']]+flow_refs,'source':(ROOT/'examples/androidhttpchain/workflow.go').read_text()}
  await s.reject('workflow.create',account_id=account,**dict(spec,evidence=[discovery['outcome_evidence']]))
  await s.reject('workflow.create',token=s.reader,account_id=account,**spec)
  checks['matching_http_evidence_and_explicit_grants_required']=True
  version=await call('workflow.create',**spec);assert version['spec']['http_outcome_policy_sha256'];version=await call('workflow.build',version_id=version['id']);report['version_id']=version['id'];checks['agent_authored_http_source_admitted_and_built']=True
  cases=[await discover(q) for q in ['coffee','no-match']]
  captures_before=set(json.loads((s.root/'state.json').read_text())['captures']);requests_before=len(origin.requests)
  bad=copy.deepcopy(cases);bad[0]['expected']['total_stock']=999;await s.reject('workflow.validate',account_id=account,version_id=version['id'],cases=bad)
  bad=copy.deepcopy(cases);bad[0]['input']['query']='different';await s.reject('workflow.validate',account_id=account,version_id=version['id'],cases=bad)
  bad=copy.deepcopy(cases);bad[1]['outcome_evidence']=bad[0]['outcome_evidence'];await s.reject('workflow.validate',account_id=account,version_id=version['id'],cases=bad)
  assert len(origin.requests)==requests_before;checks['forged_result_wrong_input_and_reused_capture_refused_before_http']=True
  print('Validating brokered Go against fresh Android UI outcomes',flush=True);version=await call('workflow.validate',version_id=version['id'],cases=cases);assert version['validated'];assert len(origin.requests)==requests_before+4
  assert all(c['match'] and c['broker']['calls']=={'catalog.select':1,'catalog.result':1} for c in version['validation']);report['validation']=version['validation'];checks['two_fresh_ui_go_comparisons_with_broker_audits']=True
  assert set(json.loads((s.root/'state.json').read_text())['captures'])==captures_before;assert_closed('127.0.0.1:'+str(port));checks['validation_started_no_emulator_or_proxy']=True
  await call('account.access',principals=['reader'],grants={'reader':['operations.network.discover','evidence.network']})
  for mode in ['cli','mcp']:
   args={'account_id':account,'run_id':first_run};command=[str(BINARY),'call' if mode=='cli' else 'mcp','--url',s.url]
   if mode=='cli':command+=['operations.network.discover'];payload=args
   else:payload={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'operations_network_discover','arguments':args}}
   result=await asyncio.to_thread(subprocess.run,command,input=json.dumps(payload)+'\n',capture_output=True,text=True,env=dict(os.environ,WORKFLOW_TOKEN=s.reader),timeout=20,check=True);value=json.loads(result.stdout)
   if mode=='mcp':
    assert not value['result'].get('isError');value=json.loads(next(c['text'] for c in value['result']['content'] if c['type']=='text'))
   assert value['analysis']['dependency_candidates'][0]['distinct_values']==2
  checks['granted_cli_mcp_network_discovery']=True
  expired=next(iter(origin.selections));origin.expire()
  try:urllib.request.urlopen('http://127.0.0.1:7345/api/result?selection_id='+expired,timeout=5);raise AssertionError('expired identifier accepted')
  except urllib.error.HTTPError as error:assert error.code==410
  checks['recorded_identifiers_expire']=True
  await call('account.access',principals=['reader'],grants={'reader':['workflow.run','job.get']},http_operations={'reader':['catalog.select','catalog.result']})
  await s.reject('operations.network.discover',token=s.reader,account_id=account,run_id=first_run);checks['network_discovery_revocation']=True
  await s.stop();await s.start()
  async def finish_job(job):
   for _ in range(240):
    job=await call('job.get',job_id=job['id'])
    if job['state'] not in ('queued','running'):break
    await asyncio.sleep(.25)
   assert job['state']=='completed' and not job.get('capture_run_id');assert job['result']['broker']['calls']=={'catalog.select':1,'catalog.result':1};return job
  print('Running delegated HTTP job after restart, with no device runtime',flush=True)
  job=await finish_job(await call('workflow.run',token=s.reader,version_id=version['id'],input={'query':'mug'}));assert job['result']['output']=={'query':'mug','items':[{'name':'Ceramic mug','stock':2}],'total_stock':2};report['job']=job;checks['delegated_restarted_job_without_device']=True;assert origin.selections and expired not in origin.selections;checks['fresh_prerequisite_obtained_after_expiry']=True
  for mode in ['cli','mcp']:
   args={'account_id':account,'version_id':version['id'],'input':{'query':'tea'}};command=[str(BINARY),'call' if mode=='cli' else 'mcp','--url',s.url]
   if mode=='cli':command+=['workflow.run'];payload=args
   else:payload={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'workflow_run','arguments':args}}
   result=await asyncio.to_thread(subprocess.run,command,input=json.dumps(payload)+'\n',capture_output=True,text=True,env=dict(os.environ,WORKFLOW_TOKEN=s.reader),timeout=20,check=True);value=json.loads(result.stdout)
   if mode=='mcp':
    assert not value['result'].get('isError');value=json.loads(next(c['text'] for c in value['result']['content'] if c['type']=='text'))
   result=await finish_job(value);assert result['result']['output']['total_stock']==11
  checks['cli_and_mcp_saved_http_execution']=True
  schedule=await call('schedule.create',version_id=version['id'],input={'query':'coffee'},next=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=2)).isoformat())
  for _ in range(80):
   schedule=await call('schedule.get',schedule_id=schedule['id'])
   if schedule.get('last_job'):break
   await asyncio.sleep(.25)
  scheduled=await finish_job({'id':schedule['last_job']});assert scheduled['result']['output']['total_stock']==5;assert not schedule['enabled'];checks['one_shot_schedule_without_device']=True
  assert set(json.loads((s.root/'state.json').read_text())['captures'])==captures_before;assert_closed('127.0.0.1:'+str(port));checks['routine_runs_created_no_captures']=True
  await call('account.access',principals=['reader'],grants={'reader':['workflow.run','job.get']},http_operations={'reader':[]})
  before=len(origin.requests);await s.reject('workflow.run',token=s.reader,account_id=account,version_id=version['id'],input={'query':'tea'});assert len(origin.requests)==before;checks['http_operation_revocation_before_dispatch']=True
  regression=await asyncio.to_thread(subprocess.run,[str(ROOT/'work/venv/bin/python'),str(ROOT/'scripts/verify_fixture.py'),'--broker','--output',str(ROOT/'outputs/network-discovery-browser.json')],env=dict(os.environ,WORKFLOW_URL=s.url,WORKFLOW_TOKEN=s.token),capture_output=True,text=True,timeout=240);(state/'browser.log').write_text(regression.stdout+regression.stderr);assert regression.returncode==0;checks['browser_go_regression']=True
  report['status']='passed'
 except BaseException as error:report['status']='failed';report['failure_type']=type(error).__name__;raise
 finally:
  if run:
   try:await call('capture.stop',run_id=run)
   except Exception:pass
  await s.stop();s.log.close();records=json.loads((s.root/'state.json').read_text()).get('captures',{}).values();clean=all(v['state'] in ('completed','failed','interrupted') and (not v.get('cleanup_error') or v.get('cleanup_verification')) and (not v.get('http_observer') or v['http_observer']['closed']) for v in records)
  if clean:
   for home in homes:shutil.rmtree(home)
  checks['owned_avds_removed_after_verified_cleanup']=clean;origin.close();report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();(ROOT/'outputs/network-discovery-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 assert all(checks.values());print(json.dumps({'status':report['status'],'checks':len(checks)}))
if __name__=='__main__':asyncio.run(main())
