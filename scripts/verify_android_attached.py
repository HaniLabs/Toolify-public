#!/usr/bin/env python3
"""Actual Cua Mobile against an externally owned test emulator.
The original bridge owns the runtime; the attachment must preserve it. This is
not a physical USB result, product integration, or account-isolation proof.
"""
import asyncio,base64,datetime,fcntl,hashlib,json,os,pathlib,shutil,subprocess,sys,uuid,re,xml.etree.ElementTree as ET
ROOT=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from integrations.android.attached_transport import AttachedTransport,inventory
from integrations.android.bridge import Device
from cua_sandbox.interfaces.mobile import Mobile

async def main():
 os.umask(0o077)
 state=ROOT/'work'/('android-attached-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 # Reuse the previously verified test image through APFS clone-on-write. A new
 # default 6 GiB userdata image requires 7.2 GiB free even when mostly sparse.
 seed=ROOT/'work/android/cua-home/android-avd/workflow-android-verification.avd'
 if not (seed/'userdata-qemu.img').is_file():raise RuntimeError('Existing controlled verifier AVD required; run verify_android.py first')
 avd_home=state/'runtime/android-avd';avd_home.mkdir(parents=True,mode=0o700)
 avd=avd_home/'workflow-device.avd'
 with (ROOT/'work/android/verification.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  subprocess.run(['/bin/cp','-cR',str(seed),str(avd)],check=True)
 for lock in avd.glob('*.lock'):
  if lock.is_dir() and not lock.is_symlink():shutil.rmtree(lock)
  else:lock.unlink()
 (avd_home/'workflow-device.ini').write_text('avd.ini.encoding=UTF-8\npath='+str(avd)+'\ntarget=android-34\n')
 config=avd/'config.ini';config.write_text(config.read_text().replace('workflow-android-verification','workflow-device'))
 evidence=state/'evidence';evidence.mkdir(mode=0o700)
 report={'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','scope':'Actual Cua Mobile/Device via socket attachment to separately owned emulator; not USB or remote-host verification','checks':{},'evidence_directory':str(evidence),'artifacts':[],'seed_avd':str(seed),'seed_method':'APFS copy-on-write; source retained'};checks=report['checks']
 bridge=None;transport=None;binding=None;clean=False
 async def read():
  line=await asyncio.wait_for(bridge.stdout.readline(),360)
  if not line:raise RuntimeError('Owned emulator bridge closed before readiness')
  value=json.loads(line)
  if 'error' in value:raise RuntimeError(value['error'])
  return value['result']
 def retain(result,label):
  for i,artifact in enumerate(result.get('artifacts',[])):
   data=base64.b64decode(artifact['data']);name=f'{label}-{i}'+('.png' if artifact['kind']=='ui.screenshot' else '.txt')
   (evidence/name).write_bytes(data)
   report['artifacts'].append({'kind':artifact['kind'],'file':name,'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()})
 async def snapshot(device,label):
  (evidence/(label+'-pre-dump.png')).write_bytes(await transport.screenshot())
  try:
   async with asyncio.timeout(90):
    for attempt in range(3):
     try:
      value=await device.call('android_snapshot',{})
      break
     except RuntimeError:
      if transport._closed or attempt==2:raise
      await asyncio.sleep(3)
  except Exception:
   # Compare with the unchanged owner transport on this same runtime, after
   # the failed read has returned. Never replay the preceding UI action.
   bridge.stdin.write(b'{"tool":"android_snapshot","arguments":{}}\n');await bridge.stdin.drain()
   try:
    owner=await read();retain(owner,label+'-owner-comparison')
    (evidence/'owner-comparison.json').write_text(json.dumps({'snapshot_succeeded':True,'nodes':owner.get('nodes')}))
   except Exception as e:(evidence/'owner-comparison.json').write_text(json.dumps({'snapshot_succeeded':False,'error':str(e)}))
   raise
  retain(value,label)
  xml=ET.fromstring(base64.b64decode(next(a for a in value['artifacts'] if a['kind']=='android.ui')['data']))
  return value,xml
 class DiagnosticTransport(AttachedTransport):
  async def _shell(self,*args,**kwargs):
   try:
    result=await super()._shell(*args,**kwargs)
    if result.returncode:
     with (evidence/'command-failures.log').open('ab') as log:log.write(str(result.returncode).encode()+b' '+result.stderr[:4096]+b'\n')
    return result
   except BaseException as e:
    with (evidence/'command-failures.log').open('a') as log:log.write(type(e).__name__+': '+str(e)+'\n')
    raise
 class OwnerDevice:
  async def call(self,tool,arguments):
   bridge.stdin.write((json.dumps({'tool':tool,'arguments':arguments})+'\n').encode());await bridge.stdin.drain()
   return await read()
 async def attach():
  nonlocal transport
  probe=AttachedTransport('127.0.0.1:5039',binding['serial'],1,require_usb=False)
  try:
   async with asyncio.timeout(3):rows=inventory(await probe._host('host:devices-l'))
  finally:await probe.disconnect()
  match=next(r for r in rows if r['serial']==binding['serial'])
  transport=DiagnosticTransport('127.0.0.1:5039',binding['serial'],int(match['transport_id']),require_usb=False)
  await transport.connect()
  assert transport.boot_id==binding['boot_id']
  return Device(transport,Mobile(transport),'com.android.settings',binding['serial'],binding['boot_id'])
 try:
  print('Starting separately owned emulator for attached Cua transport check',flush=True)
  with (state/'bridge.log').open('wb') as log:
   bridge=await asyncio.create_subprocess_exec(str(ROOT/'work/android/venv/bin/python'),'-u',str(ROOT/'integrations/android/bridge.py'),str(state/'runtime'),'com.android.settings',stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=log,limit=8<<20)
   ready=await read();assert ready['lifecycle']=='cancellation-ready-v1'
   bridge.stdin.write(b'{"start":true}\n');await bridge.stdin.drain();binding=await read()
   report['binding']=binding
   # The test owner resets only its disposable fixture app before attachment,
   # matching verify_android.py's am start -S precondition. The adapter itself
   # never stops an externally owned app during connect or disconnect.
   reset=await asyncio.create_subprocess_exec(str(ROOT/'work/android/sdk/platform-tools/adb'),'-P','5039','-s',binding['serial'],'shell','am','force-stop','com.android.settings',stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
   try:await asyncio.wait_for(reset.communicate(),15)
   finally:
    if reset.returncode is None:reset.kill();await reset.wait()
   assert reset.returncode==0
   report['fixture_preparation']='Owner force-stopped Settings on its disposable copied emulator before attachment'
   device=await attach();checks['bound_same_transport_boot']=True
   if '--owner-baseline' in sys.argv:device=OwnerDevice();report['owner_baseline']=True
   print('Attached to existing emulator; exercising Cua launch, snapshot and tap',flush=True)
   await device.call('android_launch',{})
   await asyncio.sleep(2)  # Existing Android verifier's app-settling interval.
   before,xml=await snapshot(device,'before')
   matches=[n for n in xml.iter('node') if n.get('text')=='Battery' and n.get('workflow-ref')]
   assert len(matches)==1
   await device.call('android_tap',{'snapshot_id':before['snapshot_id'],'ref':matches[0].get('workflow-ref')})
   await asyncio.sleep(2)  # Observe the resulting page; never repeat the tap.
   after,xml=await snapshot(device,'battery')
   texts=[n.get('text','') for n in xml.iter('node')]
   assert 'Battery percentage' in texts
   battery=await device.call('android_battery',{});retain(battery,'battery-service')
   level=json.loads(base64.b64decode(battery['artifacts'][0]['data']))['level']
   assert any(re.fullmatch(str(level)+r'\s*%', text) for text in texts)
   checks['real_cua_mobile_ui_matches_battery_service']=True
   retain(await device.call('android_logcat',{}),'logcat');checks['bounded_logcat']=True
   # Deliberately wrong expected boot must refuse Cua Back before dispatch.
   transport.boot_id='00000000-0000-0000-0000-000000000000'
   try:await Mobile(transport).back();raise AssertionError('wrong boot accepted')
   except RuntimeError:pass
   assert transport._closed
   device=await attach();unchanged,xml=await snapshot(device,'after-guard-refusal')
   assert any(n.get('text')=='Battery percentage' for n in xml.iter('node'))
   checks['wrong_boot_refused_without_navigation']=True
   await transport.disconnect();os.kill(binding['emulator_pid'],0)
   # The external owner remains usable and reports the original boot after detach.
   bridge.stdin.write(b'{"tool":"android_battery","arguments":{}}\n');await bridge.stdin.drain()
   owner_result=await read();assert owner_result['scope']['boot_id']==binding['boot_id']
   checks['detach_preserves_owner_device_and_adb']=True
   report['status']='passed'
 except BaseException as error:
  report['status']='failed';report['failure_type']=type(error).__name__
  if binding and bridge and bridge.returncode is None:
   # Device-wide logs belong only to this disposable test emulator and remain private.
   adb=ROOT/'work/android/sdk/platform-tools/adb'
   for label,args in [('device-log',['logcat','-d','-t','1000']),('device-memory',['cat','/proc/meminfo']),('device-events',['logcat','-b','events','-d','-t','2000']),('last-anr',['dumpsys','activity','lastanr'])]:
    result=await asyncio.create_subprocess_exec(str(adb),'-P','5039','-s',binding['serial'],'shell',*args,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE)
    try:out,err=await asyncio.wait_for(result.communicate(),10)
    except TimeoutError:result.kill();await result.wait()
    else:(evidence/(label+'.txt')).write_bytes(out[:2<<20])
   bridge.stdin.write(b'{"tool":"android_snapshot","arguments":{}}\n');await bridge.stdin.drain()
   try:
    owner=await read();retain(owner,'final-owner-comparison')
    (evidence/'final-owner-comparison.json').write_text(json.dumps({'snapshot_succeeded':True,'nodes':owner.get('nodes'),'interaction_available':owner.get('interaction_available')}))
   except Exception as e:(evidence/'final-owner-comparison.json').write_text(json.dumps({'snapshot_succeeded':False,'error':str(e)}))
  raise
 finally:
  if transport:await transport.disconnect()
  if bridge and bridge.returncode is None:
   bridge.stdin.close()
   try:await asyncio.wait_for(bridge.wait(),45)
   except TimeoutError:
    report['cleanup_error']='Owned bridge did not finish; runtime retained for investigation'
   else:clean=bridge.returncode==0
  if binding and clean:
   try:os.kill(binding['emulator_pid'],0)
   except ProcessLookupError:checks['owner_cleanup_verified']=True
   else:clean=False;report['cleanup_error']='Owned emulator still present'
  # Delete only the test-generated AVD after its owning bridge and emulator exit.
  # Keep reports, pixels and log evidence; never delete pre-existing emulator disks.
  if clean and (state/'runtime/android-avd').is_dir():
   shutil.rmtree(state/'runtime/android-avd');checks['test_generated_avd_removed']=True
  if not clean:report['status']='failed'
  (ROOT/('outputs/android-attached-owner-baseline.json' if '--owner-baseline' in sys.argv else 'outputs/android-attached-checks.json')).write_text(json.dumps(report,indent=2)+'\n')
 if report.get('status')!='passed':raise RuntimeError('Attached transport verification failed')
 print(json.dumps({'status':report['status'],'checks':len(checks),'report':'outputs/android-attached-checks.json'}),flush=True)

if __name__=='__main__':asyncio.run(main())
