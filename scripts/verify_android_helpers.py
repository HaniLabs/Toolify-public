#!/usr/bin/env python3
"""Real Cua private app process stream, restart, opt-out and evidence checks."""
from client import next_evidence_after
import asyncio,datetime,hashlib,json,os,pathlib,shutil,subprocess,uuid,xml.etree.ElementTree as ET
from verify_android_apps import LocalService,seed_environment
from client import ROOT
PACKAGE='org.workflow.helperfixture'
APK=ROOT/'work/android/helper-fixture/input-fixture.apk'
BINARY=pathlib.Path(os.environ.get('WORKFLOW_ANDROID_BINARY',str(ROOT/'work/workflow-android-helpers')))

async def main():
 os.umask(0o077);state=ROOT/'work'/('android-helpers-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 s=LocalService(state/'product','',binary=BINARY,request_timeout=395);active=None;homes=[];clean=True
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','binary_sha256':hashlib.sha256(BINARY.read_bytes()).hexdigest(),'state_directory':str(state),'scope':'Controlled owned Android 14 emulator and private worker fixture; no physical device or general IPC causality claim','checks':{}};checks=report['checks']
 async def call(op,**args):return await s.call(op,account_id='device',**args)
 async def action(tool,**args):return await call('capture.action',run_id=active,tool=tool,arguments=args)
 async def observe():
  for attempt in range(3):
   try:v=await action('android_snapshot');break
   except RuntimeError:
    if attempt==2:raise
    report['snapshot_retries']=report.get('snapshot_retries',0)+1;await asyncio.sleep(2)
  assert v['result']['interaction_available'];raw=await call('evidence.artifact',event_ref=v['artifacts'][0]);return v,ET.fromstring(raw['text'])
 async def tap(label):
  v,tree=await observe();nodes=[n for n in tree.iter('node') if n.get('content-desc')==label and n.get('workflow-ref')];assert len(nodes)==1,label
  return await action('android_tap',snapshot_id=v['result']['snapshot_id'],ref=nodes[0].get('workflow-ref'))
 async def rows(kind):
  result=[];after=0
  for _ in range(32):
   response=(await call('evidence.search',run_id=active,kind=kind,after=after,limit=200))
   page=response['events'];result+=page
   next_after=next_evidence_after(response,after)
   if next_after is None:return result
   after=next_after
  raise AssertionError('Evidence paging budget')
 async def wait_rows(kind,predicate):
  for _ in range(80):
   values=await rows(kind)
   if predicate(values):return values
   await asyncio.sleep(.5)
  raise AssertionError('Missing observation '+kind)
 async def private_messages():
  events=await rows('android.stream.log');messages=[]
  for e in events:
   raw=await call('evidence.artifact',event_ref=active+'/'+e['id'])
   assert hashlib.sha256(raw['text'].encode()).hexdigest()==e['data']['sha256']
   if 'private-' in raw['text']:messages.append((e,raw['text']))
  assert 'private-operation' not in json.dumps(events) and 'private-request' not in json.dumps(events)
  return messages
 async def stop():
  nonlocal active
  rid=active;await call('capture.stop',run_id=rid);record=await call('capture.get',run_id=rid)
  assert record['state']=='completed' and not record.get('cleanup_error'),record
  active=None;return record
 try:
  await s.start();digest=hashlib.sha256(APK.read_bytes()).hexdigest()
  await s.call('android.app.import',source_path=str(APK),sha256=digest,package=PACKAGE)
  for helpers in [['worker','worker'],['worker;id'],[':worker']]:
   await s.reject('environment.put',id='bad',kind='android-emulator',android_package=PACKAGE,android_logcat_stream=True,android_logcat_helpers=helpers)
  checks['public_helper_selection_refusal']=True
  await s.call('environment.put',id='device',kind='android-emulator',android_package=PACKAGE,android_apk_sha256=digest,android_logcat_stream=True,android_logcat_helpers=['worker'])
  await s.call('account.put',id='device',environment_id='device',principals=['reader'],grants={'reader':['capture.get','evidence.search']})
  homes.append(seed_environment(s.root,'device'))
  print('Starting owned helper fixture capture',flush=True)
  start=await call('capture.start');active=start['run_id'];report['run_id']=active
  assert start['capabilities']['logcat_helpers']==['worker'];checks['declared_public_capability']=True
  await asyncio.sleep(30);await action('android_launch');await tap('Connect worker')
  bound=await wait_rows('android.stream.process.bound',lambda es:len({e['data']['process_name'] for e in es})==2)
  assert {e['data']['process_role'] for e in bound}=={'main','selected-private-helper'}
  assert len({e['data']['uid'] for e in bound})==1 and all(e['data']['uid']>=10000 for e in bound)
  checks['actual_distinct_pid_same_app_uid']=len({e['process_id'] for e in bound})==2
  first=next(e['process_id'] for e in bound if e['data']['process_role']=='selected-private-helper')
  await tap('Run helper operation');await asyncio.sleep(2)
  v,tree=await observe();assert any(n.get('text')=='Worker result 1' for n in tree.iter('node'));report['first_outcome']=v['evidence_ref']
  messages=await private_messages();assert any('worker private-operation' in m for e,m in messages) and any('main private-request' in m for e,m in messages)
  checks['cua_ui_and_both_protected_message_sources']=True
  sample=next(e for e,m in messages if 'worker private-operation' in m)
  await s.reject('evidence.artifact',token=s.reader,account_id='device',event_ref=active+'/'+sample['id']);checks['raw_log_grant_required']=True
  print('Restarting fixture worker through Cua UI',flush=True)
  await tap('Restart worker')
  bound=await wait_rows('android.stream.process.bound',lambda es:len({(e['process_id'],e['data']['process_start_ticks']) for e in es if e['data']['process_role']=='selected-private-helper'})>=2)
  await tap('Run helper operation');await asyncio.sleep(2)
  v,tree=await observe();assert any(n.get('text')=='Worker result 3' for n in tree.iter('node'));report['restarted_outcome']=v['evidence_ref']
  messages=await private_messages();assert any(e['process_id']!=first and 'worker private-operation' in m for e,m in messages)
  checks['restarted_helper_new_epoch_and_fresh_logs']=True
  report['bindings']=bound;report['capture']=await stop();checks['drained_streams_before_owned_emulator_stop']=True
  assert report['capture']['coverage']['modules']['android-logcat']=='streamed'
  assert not any(k in report['capture']['coverage'].get('missing',{}) for k in ['missing_final_coverage','stream_stop_failed','collector_observation_failed','stream_forced_stop'])
  export=await asyncio.to_thread(subprocess.run,[str(ROOT/'work/venv/bin/python'),str(ROOT/'integrations/bench_export.py'),'--account','device','--run',report['run_id'],'--url',s.url,'--token-file',str(s.root/'owner.token'),'--include-images','--output',str(state/'bench-export')],capture_output=True,text=True,check=True,timeout=90)
  report['bench']=json.loads(export.stdout);assert report['bench']['image_pixels_roundtrip_verified'];checks['completed_bench_export']=True
  # A second account gets its own AVD and immutable main-only selection.
  await s.call('environment.put',id='main-only',kind='android-emulator',android_package=PACKAGE,android_apk_sha256=digest,android_logcat_stream=True)
  await s.call('account.put',id='main-only',environment_id='main-only')
  homes.append(seed_environment(s.root,'main-only'))
  # Rebind account convenience function without changing the environment.
  async def main_call(op,**args):return await s.call(op,account_id='main-only',**args)
  call=main_call
  print('Checking main-only opt-out with the same two-process app',flush=True)
  start=await call('capture.start');active=start['run_id'];await asyncio.sleep(30);await action('android_launch');await tap('Connect worker')
  await wait_rows('android.stream.process.bound',lambda es:bool(es));await asyncio.sleep(4);await tap('Run helper operation');await asyncio.sleep(2)
  v,tree=await observe();assert any(n.get('text')=='Worker result 1' for n in tree.iter('node'))
  messages=await private_messages();assert any('main private-request' in m for e,m in messages) and not any('worker private-operation' in m for e,m in messages)
  assert all(e['data']['process_name']==PACKAGE for e in await rows('android.stream.process.bound'))
  report['main_only_capture']=await stop();checks['main_only_excludes_running_helper']=True
  env=dict(os.environ,WORKFLOW_URL=s.url,WORKFLOW_TOKEN=s.token)
  browser=await asyncio.to_thread(subprocess.run,[str(ROOT/'work/venv/bin/python'),str(ROOT/'scripts/verify_fixture.py'),'--broker','--output',str(ROOT/'outputs/android-helper-browser-regression.json')],env=env,capture_output=True,text=True,timeout=240)
  (state/'browser-regression.txt').write_text(browser.stdout+browser.stderr);assert browser.returncode==0,browser.stderr[-1000:];checks['fresh_browser_go_regression']=True
  report['status']='passed';assert all(checks.values())
 except BaseException as e:
  report['status']='failed';report['error_type']=type(e).__name__;raise
 finally:
  if active:
   try:await stop()
   except Exception:clean=False
  try:await s.stop()
  except Exception:clean=False
  s.log.close()
  state_file=s.root/'state.json'
  if state_file.exists():
   captures=json.loads(state_file.read_text()).get('captures',{}).values()
   clean=clean and all(c.get('state')=='completed' and not c.get('cleanup_error') for c in captures)
  if clean:
   for home in homes:shutil.rmtree(home)
  report['test_avd_cleanup']=clean
  (ROOT/'outputs/android-helper-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'checks':len(checks),'report':'outputs/android-helper-checks.json'}),flush=True)
if __name__=='__main__':asyncio.run(main())
