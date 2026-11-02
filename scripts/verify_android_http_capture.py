#!/usr/bin/env python3
"""Public product HTTP capture, scoped originals, saved Go and failure recovery."""
import asyncio,base64,copy,datetime,hashlib,json,os,pathlib,shutil,signal,socket,subprocess,uuid,xml.etree.ElementTree as ET
from verify_android_apps import LocalService,seed_environment
from verify_android_workflows import POLICY,node
from verify_http_capture import Origin,SECRET,assert_closed
from client import ROOT
PACKAGE='org.workflow.networkfixture';APK=ROOT/'work/android/network-fixture/input-fixture.apk';BINARY=ROOT/'work/workflow-android-http-capture'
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
 os.umask(0o077);state=ROOT/'work'/('android-http-capture-'+uuid.uuid4().hex[:10]);state.mkdir();s=NetworkService(state/'product','',binary=BINARY,request_timeout=905);origin=Origin();run=None;homes=[];account='device'
 with socket.socket() as probe:probe.bind(('127.0.0.1',0));port=probe.getsockname()[1]
 proxy={'kind':'http','address':'10.0.2.2:'+str(port)};config={'origins':['http://10.0.2.2:7345'],'emulator_host_alias':True,'disruptive_proxy_assurance':True};policy=copy.deepcopy(POLICY);policy['read_only_assurance']='Reset changes local query only. Search performs one read-only GET against the controlled local catalog.'
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','state_directory':str(state),'binary_sha256':hashlib.sha256(BINARY.read_bytes()).hexdigest(),'scope':'Public owned-emulator HTTP capture and protected originals; controlled app requests and saved Go; no app/process attribution, HTTPS interception or transparent traffic claim','checks':{}};checks=report['checks']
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
  await s.start();caps=await s.call('capabilities');assert caps['http_network_capture']['configured'];checks['runtime_capability_advertised']=True
  for bad in [dict(config,disruptive_proxy_assurance=False),dict(config,origins=['https://10.0.2.2:443']),dict(config,unknown=True)]:await s.reject('environment.put',id='bad',kind='android-emulator',android_package=PACKAGE,android_http_proxy=proxy,android_http_capture=bad)
  await s.reject('environment.put',id='bad-usb',kind='android-usb',android_package=PACKAGE,android_http_proxy=proxy,android_http_capture=config,android_usb_serial='unused',android_shared_device_assurance=True);checks['invalid_unsafe_and_usb_configuration_refused']=True
  digest=hashlib.sha256(APK.read_bytes()).hexdigest();await s.call('android.app.import',source_path=str(APK),sha256=digest,package=PACKAGE)
  await s.call('environment.put',id='device',kind='android-emulator',android_package=PACKAGE,android_apk_sha256=digest,android_http_proxy=proxy,android_http_capture=config,android_policy=policy)
  await s.call('account.put',id='device',environment_id='device',principals=['reader'],grants={'reader':['evidence.search','evidence.artifact','capture.get']});homes.append(seed_environment(s.root,'device'))
  print('Starting public captured HTTP discovery',flush=True);await start();first_run=run;tea=await search('tea');sample=await match_network(run,tea['expected']);discovery=await search('coffee');await match_network(run,discovery['expected'])
  ref=run+'/'+sample['id'];await s.reject('evidence.network',token=s.reader,account_id=account,event_ref=ref);await s.reject('evidence.artifact',account_id=account,event_ref=ref);checks['network_originals_require_separate_grant']=True
  events=await rows(run);assert len(events)==2;assert SECRET not in json.dumps(events);report['discovery_capture']=await stop();checks['two_cua_outcomes_match_unified_http_evidence']=True
  await call('account.access',principals=['reader'],grants={'reader':['evidence.search','evidence.artifact','evidence.network','capture.get']})
  assert SECRET in (await call('evidence.network',token=s.reader,event_ref=ref))['text'] or any(base64.b64decode(v).decode(errors='replace').find(SECRET)>=0 for pair in json.loads((await call('evidence.network',token=s.reader,event_ref=ref))['text'])['response']['headers'] for v in pair)
  for mode in ['cli','mcp']:
   args={'account_id':account,'event_ref':ref};command=[str(BINARY),'call' if mode=='cli' else 'mcp','--url',s.url]
   if mode=='cli':command+=['evidence.network'];payload=args
   else:payload={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'evidence_network','arguments':args}}
   result=await asyncio.to_thread(subprocess.run,command,input=json.dumps(payload)+'\n',capture_output=True,text=True,env=dict(os.environ,WORKFLOW_TOKEN=s.reader),timeout=20,check=True);value=json.loads(result.stdout)
   if mode=='mcp':assert not value['result'].get('isError')
   assert ref in result.stdout
  checks['explicit_grant_api_cli_mcp_retrieval']=True
  spec={'name':'captured-network-catalog','mode':'interactive','transport':'cua','read_only':True,'timeout_seconds':120,'operations':[policy['operation']],'evidence':[discovery['outcome_evidence']],'source':(ROOT/'examples/androidcatalog/workflow.go').read_text()}
  version=await call('workflow.create',**spec);version=await call('workflow.build',version_id=version['id']);report['version_id']=version['id']
  bench=await asyncio.to_thread(subprocess.run,[str(ROOT/'work/venv/bin/python'),str(ROOT/'integrations/bench_export.py'),'--account',account,'--run',first_run,'--url',s.url,'--token-file',str(s.root/'owner.token'),'--include-images','--output',str(state/'bench')],capture_output=True,text=True,check=True,timeout=90);report['bench']=json.loads(bench.stdout);assert report['bench']['image_pixels_roundtrip_verified'];checks['unified_completed_trace_bench_roundtrip']=True
  cases=[await discover(q) for q in ['coffee','no-match']]
  print('Validating saved Go with owned network collectors',flush=True);version=await call('workflow.validate',version_id=version['id'],cases=cases);assert version['validated'];checks['two_fresh_saved_go_comparisons']=True
  await s.stop();await s.start();print('Running held-out saved job after restart',flush=True);job=await call('workflow.run',version_id=version['id'],input={'query':'mug'})
  for _ in range(1800):
   job=await call('job.get',job_id=job['id'])
   if job['state'] not in ('queued','running'):break
   await asyncio.sleep(.25)
  assert job['state']=='completed';await match_network(job['capture_run_id'],job['result']['output']);record=await call('capture.get',run_id=job['capture_run_id']);assert record['http_observer']['closed'];report['job']=job;checks['restarted_saved_job_retains_network_capture']=True
  await call('account.access',principals=['reader'],grants={'reader':['evidence.search','evidence.artifact','capture.get']});await s.reject('evidence.network',token=s.reader,account_id=account,event_ref=ref);checks['network_grant_revocation']=True
  print('Checking collector loss and owner recovery',flush=True);result=await call('capture.start');run=result['run_id'];record=await call('capture.get',run_id=run);pid=record['http_observer']['helper']['pid'];assert os.getpgid(pid)==pid
  assert int(subprocess.check_output(['/bin/ps','-p',str(pid),'-o','ppid='],text=True).strip())==s.process.pid;os.kill(pid,signal.SIGKILL)
  for _ in range(180):
   record=await call('capture.get',run_id=run)
   if record['state'] in ('failed','interrupted'):break
   await asyncio.sleep(.5)
  assert record['state'] in ('failed','interrupted') and record.get('cleanup_error');await s.reject('capture.action',account_id=account,run_id=run,tool='android_snapshot',arguments={});await s.reject('capture.start',account_id=account)
  for attempt in range(20):
   try:recovered=await call('capture.verify_cleanup',run_id=run);break
   except RuntimeError:
    if attempt==19:raise
    await asyncio.sleep(.5)
  assert recovered['cleanup_verification'] and recovered['state'] in ('failed','interrupted');report['recovered_capture']=recovered;run=None;checks['collector_loss_refusal_and_owner_recovery']=True
  await s.call('environment.put',id='direct',kind='android-emulator',android_package=PACKAGE,android_apk_sha256=digest,android_http_proxy={'kind':'direct'});await s.call('account.put',id='direct',environment_id='direct');homes.append(seed_environment(s.root,'direct'));account='direct';print('Checking capture opt-out',flush=True);await start();await search('tea');assert not await rows(run);record=await stop();assert not record.get('http_observer');checks['explicit_opt_out_preserves_direct_ui']=True
  regression=await asyncio.to_thread(subprocess.run,[str(ROOT/'work/venv/bin/python'),str(ROOT/'scripts/verify_fixture.py'),'--broker','--output',str(ROOT/'outputs/android-http-capture-browser.json')],env=dict(os.environ,WORKFLOW_URL=s.url,WORKFLOW_TOKEN=s.token),capture_output=True,text=True,timeout=240);(state/'browser.log').write_text(regression.stdout+regression.stderr);assert regression.returncode==0;checks['browser_go_regression']=True
  report['status']='passed'
 except BaseException as error:report['status']='failed';report['failure_type']=type(error).__name__;raise
 finally:
  if run:
   try:await call('capture.stop',run_id=run)
   except Exception:pass
  await s.stop();s.log.close();records=json.loads((s.root/'state.json').read_text()).get('captures',{}).values();clean=all(v['state'] in ('completed','failed','interrupted') and (not v.get('cleanup_error') or v.get('cleanup_verification')) and (not v.get('http_observer') or v['http_observer']['closed']) for v in records)
  if clean:
   for home in homes:shutil.rmtree(home)
  checks['owned_avds_removed_after_verified_cleanup']=clean;origin.close();report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();(ROOT/'outputs/android-http-capture-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 assert all(checks.values());print(json.dumps({'status':report['status'],'checks':len(checks)}))
if __name__=='__main__':asyncio.run(main())
