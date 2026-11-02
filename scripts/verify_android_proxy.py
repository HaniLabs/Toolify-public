#!/usr/bin/env python3
"""Real owned-emulator HTTP proxy, direct route and saved Go verification."""
import asyncio,copy,datetime,hashlib,json,os,pathlib,shutil,subprocess,uuid,xml.etree.ElementTree as ET
from verify_android_apps import LocalService,seed_environment
from verify_android_workflows import POLICY,node
from android_proxy_fixture import Fixture
from client import ROOT
PACKAGE='org.workflow.networkfixture'
APK=ROOT/'work/android/network-fixture/input-fixture.apk'
BINARY=ROOT/'work/workflow-android-proxy'

async def main():
 os.umask(0o077);state=ROOT/'work'/('android-proxy-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 fixture=Fixture();s=LocalService(state/'product','',binary=BINARY,request_timeout=905)
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','state_directory':str(state),'binary_sha256':hashlib.sha256(BINARY.read_bytes()).hexdigest(),'scope':'Controlled Android 14 default HTTP proxy preference; actual local HTTP app requests and saved interactive Go, not VPN/traffic containment or arbitrary app proof','checks':{}};checks=report['checks'];run=None;account='network';homes=[];clean=True
 digest=hashlib.sha256(APK.read_bytes()).hexdigest();binding='http://'+fixture.config['address']
 policy=copy.deepcopy(POLICY);policy['read_only_assurance']='Reset clears the local query. Search performs one read-only GET against the controlled local catalog and displays JSON; it changes no business state.'
 async def call(op,**args):return await s.call(op,account_id=account,**args)
 async def action(tool,**args):return await call('capture.action',run_id=run,tool=tool,arguments=args)
 async def observe():
  for attempt in range(3):
   try:v=await action('android_snapshot');break
   except RuntimeError:
    if attempt==2:raise
    report['fresh_snapshot_retries']=report.get('fresh_snapshot_retries',0)+1;await asyncio.sleep(2)
  assert v['result']['interaction_available'];assert v['result']['scope']['http_proxy']==('direct' if account=='direct' else binding)
  raw=await call('evidence.artifact',event_ref=v['artifacts'][0]);return v,ET.fromstring(raw['text'])
 async def tap(label):
  v,tree=await observe();await action('android_tap',snapshot_id=v['result']['snapshot_id'],ref=node(tree,label).get('workflow-ref'))
 async def search(query,failed=False):
  await tap('Reset query');await tap('Catalog query');v,tree=await observe()
  await action('android_type',snapshot_id=v['result']['snapshot_id'],ref=node(tree,'Catalog query').get('workflow-ref'),text=query)
  await tap('Search catalog')
  for _ in range(4):
   v,tree=await observe();text=node(tree,'Catalog result').get('text')
   if text!='Loading':break
   await asyncio.sleep(1)
  if failed:assert text=='Network unavailable';return
  value=json.loads(text);assert value['query']==query
  return {'input':{'query':query},'expected':value,'outcome_evidence':v['evidence_ref']}
 async def start():
  nonlocal run
  v=await call('capture.start');run=v['run_id'];assert v['binding']['http_proxy']==('direct' if account=='direct' else binding)
  await asyncio.sleep(30);await action('android_launch');return v
 async def stop():
  nonlocal run
  await call('capture.stop',run_id=run);v=await call('capture.get',run_id=run);assert v['state']=='completed' and not v.get('cleanup_error');run=None
 async def discover(q):
  print('Fresh network app observation: '+q,flush=True);await start()
  try:return await search(q)
  finally:await stop()
 try:
  await s.start()
  for cfg in [{'kind':'http','address':'host:80'},{'kind':'http','address':'10.0.2.2:80','password':'secret'},{'kind':'direct','address':'10.0.2.2:80'}]:
   await s.reject('environment.put',id='bad',kind='android-emulator',android_package=PACKAGE,android_http_proxy=cfg)
  await s.reject('environment.put',id='bad-usb',kind='android-usb',android_package=PACKAGE,android_http_proxy=fixture.config,android_usb_serial='unattached',android_shared_device_assurance=True)
  checks['public_invalid_and_usb_proxy_refusal']=True
  await s.call('android.app.import',source_path=str(APK),sha256=digest,package=PACKAGE)
  for aid,cfg in [('network',fixture.config),('direct',{'kind':'direct'})]:
   await s.call('environment.put',id=aid,kind='android-emulator',android_package=PACKAGE,android_apk_sha256=digest,android_http_proxy=cfg,android_policy=policy)
   await s.call('account.put',id=aid,environment_id=aid);homes.append(seed_environment(s.root,aid))
  print('Starting proxy routing and outage checks',flush=True);first=await start();discovery=await search('tea')
  events=fixture.snapshot();assert any(e['source']=='proxy' and e['query']=='tea' for e in events) and any(e['source']=='origin' and e['query']=='tea' and e['via_proxy'] for e in events)
  checks['real_app_request_crosses_selected_proxy']=True;report['discovery']=discovery
  fixture.available=False
  try:await search('outage-probe',failed=True)
  finally:fixture.available=True
  assert not any(e['source']=='origin' and e['query']=='outage-probe' for e in fixture.snapshot());checks['controlled_app_does_not_fallback_on_proxy_failure']=True
  # Mutate only this verifier-owned AVD behind the product to test drift refusal.
  from cua_sandbox.transport.adb import ADBTransport
  os.environ.update(ADB_SERVER_SOCKET='tcp:5039',ANDROID_ADB_SERVER_PORT='5039')
  t=ADBTransport(serial=first['binding']['serial'],sdk_root=str(ROOT/'work/android/sdk'));t._adb=t._find_adb()
  try:
   boot=await t.send('shell',command='cat /proc/sys/kernel/random/boot_id');assert boot['stdout'].strip()==first['binding']['boot_id']
   change=await t.send('shell',command='settings put global global_http_proxy_exclusion_list tampered.invalid');assert change['returncode']==0
  finally:await t.disconnect()
  await s.reject('capture.action',account_id=account,run_id=run,tool='android_snapshot',arguments={});checks['changed_proxy_preference_refused_before_observation']=True
  await stop()
  discovery=await discover('tea');report['discovery']=discovery
  spec={'name':'network-catalog','mode':'interactive','transport':'cua','read_only':True,'timeout_seconds':120,'operations':[policy['operation']],'evidence':[discovery['outcome_evidence']],'source':(ROOT/'examples/androidcatalog/workflow.go').read_text()}
  version=await call('workflow.create',**spec);version=await call('workflow.build',version_id=version['id']);checks['saved_go_bound_to_proxy_policy']=True
  cases=[await discover(q) for q in ['coffee','no-match']]
  print('Comparing saved Go with two fresh proxied UI outcomes',flush=True)
  version=await call('workflow.validate',version_id=version['id'],cases=cases);assert version['validated'];checks['two_fresh_proxied_go_comparisons']=True
  await s.stop();await s.start()
  print('Executing held-out proxied job after coordinator restart',flush=True)
  job=await call('workflow.run',version_id=version['id'],input={'query':'mug'})
  for _ in range(1800):
   job=await call('job.get',job_id=job['id'])
   if job['state'] not in ('queued','running'):break
   await asyncio.sleep(.25)
  assert job['state']=='completed' and job['result']['output']=={'query':'mug','items':[{'name':'Ceramic mug','stock':2}],'total_stock':2}
  assert any(e['source']=='origin' and e['query']=='mug' and e['via_proxy'] for e in fixture.snapshot());checks['restarted_saved_job_uses_proxy']=True;report['job']=job;report['version_id']=version['id']
  account='direct';print('Checking explicitly direct environment',flush=True);await start();await search('direct-probe');await stop()
  rows=[e for e in fixture.snapshot() if e['query']=='direct-probe'];assert len(rows)==1 and rows[0]['source']=='origin' and not rows[0]['via_proxy'];checks['direct_environment_bypasses_fixture_proxy']=True
  account='network';events=[json.loads(x) for x in (s.root/'evidence/events.jsonl').read_text().splitlines()]
  starts=[e['data']['binding'] for e in events if e['kind']=='capture.start' and e.get('account_id')=='network'];assert len(starts)==7 and len({b['boot_id'] for b in starts})==7 and all(b['http_proxy']==binding and b['apk_sha256']==digest for b in starts)
  checks['seven_fresh_boots_preserve_route_and_apk_binding']=True;report['proxy_boots']=len(starts)
  env=dict(os.environ,WORKFLOW_URL=s.url,WORKFLOW_TOKEN=s.token)
  result=await asyncio.to_thread(subprocess.run,[str(ROOT/'work/venv/bin/python'),str(ROOT/'scripts/verify_fixture.py'),'--broker','--output',str(ROOT/'outputs/android-proxy-browser-regression.json')],env=env,capture_output=True,text=True,timeout=240)
  (state/'browser-regression.txt').write_text(result.stdout+result.stderr);assert result.returncode==0;checks['browser_go_regression']=True
  assert all(checks.values());report['status']='passed'
 except BaseException as e:
  report['status']='failed';report['failure_type']=type(e).__name__;raise
 finally:
  if run:
   try:await stop()
   except Exception:clean=False
  try:await s.stop()
  except Exception:clean=False
  s.log.close();records=json.loads((s.root/'state.json').read_text()).get('captures',{}).values()
  clean=clean and all(v['state']=='completed' and not v.get('cleanup_error') for v in records)
  if clean:
   for home in homes:shutil.rmtree(home)
  checks['owned_test_avd_cleanup']=clean;report['route_observations']=fixture.snapshot();fixture.close()
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();(ROOT/'outputs/android-proxy-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'checks':len(checks)}))
if __name__=='__main__':asyncio.run(main())
