#!/usr/bin/env python3
"""Saved Go verified across product-owned, digest-pinned Android cold boots.

Uses previously agent-authored Go after fresh protected discovery. There is no
USB metadata proxy, fixture-owned live emulator, or trace-to-code compiler.
"""
import asyncio,copy,datetime,hashlib,json,os,pathlib,shutil,subprocess,uuid,xml.etree.ElementTree as ET
from verify_android_apps import LocalService,seed_environment
from verify_android_workflows import PACKAGE,POLICY,GRANTS,node
from client import ROOT
BINARY=pathlib.Path(os.environ.get('WORKFLOW_ANDROID_BINARY',str(ROOT/'work/workflow')))
APK=ROOT/'work/android/catalog-fixture/input-fixture.apk'

async def main():
 os.umask(0o077);state=ROOT/'work'/('android-owned-go-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 s=LocalService(state/'product','',binary=BINARY,request_timeout=905);run=None;home=None;clean=True
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','state_directory':str(state),'binary_sha256':hashlib.sha256(BINARY.read_bytes()).hexdigest(),'scope':'Product-owned Cua emulator with imported digest-pinned catalog APK; real protected UI and saved Go across cold boots; no physical or authenticated app proof','checks':{},'discovery_settle_seconds':30};checks=report['checks']
 digest=hashlib.sha256(APK.read_bytes()).hexdigest();bindings=[]
 async def call(op,**args):return await s.call(op,account_id='catalog',**args)
 async def observe():
  for attempt in range(3):
   try:value=await call('capture.action',run_id=run,tool='android_snapshot',arguments={});break
   except RuntimeError:
    if attempt==2:raise
    report['fresh_discovery_snapshot_retries']=report.get('fresh_discovery_snapshot_retries',0)+1;await asyncio.sleep(2)
  assert value['result']['interaction_available'] and value['result']['scope']['apk_sha256']==digest
  raw=await call('evidence.artifact',event_ref=value['artifacts'][0]);return value,ET.fromstring(raw['text'])
 async def discover(query):
  nonlocal run
  print('Fresh owned discovery: '+query,flush=True)
  start=await call('capture.start');run=start['run_id'];binding=start['binding'];assert binding['apk_sha256']==digest and binding['package']==PACKAGE
  bindings.append(binding)
  async def act(tool,value,element=None,**extra):
   args=dict(snapshot_id=value['result']['snapshot_id'],**extra)
   if element is not None:args['ref']=element.get('workflow-ref')
   return await call('capture.action',run_id=run,tool=tool,arguments=args)
  try:
   await asyncio.sleep(30)
   await call('capture.action',run_id=run,tool='android_launch',arguments={})
   value,tree=await observe();await act('android_tap',value,node(tree,'Reset query'))
   value,tree=await observe();assert node(tree,'Catalog query').get('text')==''
   await act('android_tap',value,node(tree,'Catalog query'));value,tree=await observe()
   await act('android_type',value,node(tree,'Catalog query'),text=query)
   value,tree=await observe();assert node(tree,'Catalog query').get('text')==query
   await act('android_tap',value,node(tree,'Search catalog'));value,tree=await observe()
   result=json.loads(node(tree,'Catalog result').get('text'));assert result['query']==query
   return {'input':{'query':query},'expected':result,'outcome_evidence':value['evidence_ref']}
  finally:
   await call('capture.stop',run_id=run);record=await call('capture.get',run_id=run);assert record['state']=='completed' and not record.get('cleanup_error');run=None
 async def wait_job(job):
  for _ in range(1800):
   job=await call('job.get',job_id=job['id'])
   if job['state'] not in ('queued','running'):return job
   await asyncio.sleep(.25)
  raise RuntimeError('Job wait expired; inspect the same job before further work')
 try:
  await s.start();assert not (await s.call('capabilities'))['android_usb']['configured']
  imported=await s.call('android.app.import',source_path=str(APK),sha256=digest,package=PACKAGE);report['apk']=imported
  await s.call('environment.put',id='catalog-device',kind='android-emulator',android_package=PACKAGE,android_apk_sha256=digest,android_policy=POLICY)
  await s.call('account.put',id='catalog',environment_id='catalog-device',principals=['reader'],grants={'reader':GRANTS},interactive_operations={'reader':[POLICY['operation']]})
  home=seed_environment(s.root,'catalog-device');checks['owned_apk_environment_no_usb_host']=True
  discovery=await discover('tea');report['discovery']=discovery
  source=ROOT/'examples/androidcatalog/workflow.go';report['source_sha256']=hashlib.sha256(source.read_bytes()).hexdigest()
  spec={'name':'owned-android-catalog','mode':'interactive','transport':'cua','read_only':True,'timeout_seconds':120,'operations':[POLICY['operation']],'evidence':[discovery['outcome_evidence']],'source':source.read_text()}
  await s.reject('workflow.create',token=s.reader,account_id='catalog',**spec);checks['protected_discovery_grant_required']=True
  await call('account.access',principals=['reader'],grants={'reader':GRANTS+['evidence.artifact']},interactive_operations={'reader':[POLICY['operation']]})
  version=await call('workflow.create',token=s.reader,**spec);version=await call('workflow.build',token=s.reader,version_id=version['id']);report['version_id']=version['id'];checks['evidence_linked_agent_authored_go_built']=True
  cases=[await discover(query) for query in ['tea','coffee','no-match']]
  assert len({b['boot_id'] for b in bindings})==4 and bindings[0]['provisioning']=='installed' and all(b['provisioning']=='retained' for b in bindings[1:]);checks['discovery_and_outcomes_use_four_distinct_owned_boots']=True
  await s.reject('workflow.validate',token=s.reader,account_id='catalog',version_id=version['id'],cases=[cases[0],cases[0]])
  forged=copy.deepcopy(cases);forged[0]['expected']['total_stock']=-1
  await s.reject('workflow.validate',token=s.reader,account_id='catalog',version_id=version['id'],cases=forged);checks['duplicate_and_forged_outcomes_refused']=True
  print('Validating Go through three new product-owned cold boots',flush=True)
  before=set(json.loads((s.root/'state.json').read_text())['captures'])
  validating=asyncio.create_task(call('workflow.validate',token=s.reader,version_id=version['id'],cases=cases))
  for _ in range(6000):
   current=json.loads((s.root/'state.json').read_text());new=[v for key,v in current['captures'].items() if key not in before and v['state']=='running']
   if new:
    try:await call('capture.action',run_id=new[0]['run_id'],tool='android_snapshot',arguments={})
    except RuntimeError as error:assert 'reserved' in str(error)
    else:raise AssertionError('Validation capture exposed without reservation')
    checks['validation_reserved_before_publication']=True;break
   if validating.done():break
   await asyncio.sleep(.1)
  version=await validating;assert version['validated'];checks['three_fresh_owned_go_comparisons']=True
  records=json.loads((s.root/'state.json').read_text())['captures'];validation_runs={ref.split('/')[0] for row in version['validation'] for ref in row.get('interactive_evidence',[])}
  assert len(validation_runs)==3 and all(records[r]['state']=='completed' and not records[r].get('cleanup_error') for r in validation_runs)
  checks['validation_captures_drained']=True
  await s.stop();await s.start();checks['coordinator_restart']=True
  await call('account.access',principals=['reader'],grants={'reader':GRANTS},interactive_operations={'reader':[POLICY['operation']]})
  print('Running held-out delegated query after coordinator restart',flush=True)
  held=await wait_job(await call('workflow.run',token=s.reader,version_id=version['id'],input={'query':'mug'}))
  assert held['state']=='completed' and held['result']['output']=={'query':'mug','items':[{'name':'Ceramic mug','stock':2}],'total_stock':2},held
  report['held_out_job']=held;checks['held_out_owned_job_without_artifact_grant']=True
  events=[json.loads(line) for line in (s.root/'evidence/events.jsonl').read_text().splitlines()]
  starts=[row['data']['binding'] for row in events if row['kind']=='capture.start' and row.get('account_id')=='catalog']
  assert len(starts)==8 and len({v['boot_id'] for v in starts})==8 and all(v['apk_sha256']==digest for v in starts)
  report['owned_boots']=len(starts);checks['all_eight_captures_bind_same_apk_on_distinct_boots']=True
  print('Running browser/Go regression',flush=True)
  regression=await asyncio.create_subprocess_exec(str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/android-owned-go-browser-regression.json'),env=dict(os.environ,WORKFLOW_TOKEN=s.token,WORKFLOW_URL=s.url))
  assert await regression.wait()==0;checks['browser_go_regression']=True
  report['status']='passed'
 except BaseException as error:
  report['status']='failed';report['failure_type']=type(error).__name__;raise
 finally:
  if run:
   try:await call('capture.stop',run_id=run)
   except Exception:clean=False
  try:await s.stop()
  except Exception:clean=False
  s.log.close();state_file=s.root/'state.json'
  records=json.loads(state_file.read_text()).get('captures',{}) if state_file.exists() else {}
  if not state_file.exists():clean=False
  if any(v['state'] in ('starting','running') or v.get('cleanup_error') for v in records.values()):clean=False
  if clean and home:shutil.rmtree(home)
  checks['owned_test_avd_cleanup']=clean and home is not None and not home.exists()
  if not checks['owned_test_avd_cleanup']:report['status']='failed'
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();(ROOT/'outputs/android-owned-go-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'checks':len(checks)}))
if __name__=='__main__':asyncio.run(main())
