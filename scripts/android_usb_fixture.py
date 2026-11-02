"""Test-only USB metadata proxy around a separately owned real Android emulator.
This is NOT a USB hardware emulator or physical-device attestation. Production
code has no reference to this fixture and no emulator fallback switch.
"""
import asyncio,base64,fcntl,json,os,pathlib,re,shutil,struct,sys,uuid,xml.etree.ElementTree as ET
from contextlib import asynccontextmanager
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from integrations.android.attached_transport import AttachedTransport,inventory
from cua_sandbox.interfaces.mobile import Mobile

async def message(reader):
 data=json.loads(await asyncio.wait_for(reader.readline(),360))
 if 'error' in data:raise RuntimeError(data['error'])
 return data['result']

@asynccontextmanager
async def usb_fixture(package='com.android.settings', apk=None, ready_text=None):
 os.umask(0o077)
 state=ROOT/'work'/('usb-fixture-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 seed=ROOT/'work/android/cua-home/android-avd/workflow-android-verification.avd'
 avd_home=state/'runtime/android-avd';avd_home.mkdir(parents=True)
 avd=avd_home/'workflow-device.avd'
 with (ROOT/'work/android/verification.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  import subprocess
  subprocess.run(['/bin/cp','-cR',str(seed),str(avd)],check=True)
 for p in avd.glob('*.lock'):
  if p.is_dir() and not p.is_symlink():shutil.rmtree(p)
  else:p.unlink()
 (avd_home/'workflow-device.ini').write_text('avd.ini.encoding=UTF-8\npath='+str(avd)+'\ntarget=android-34\n')
 p=avd/'config.ini';config=p.read_text().replace('workflow-android-verification','workflow-device')
 # Reduce software-rendering load only for the disposable input APK fixture.
 # Preserve the seed and the same logical screen dimensions/density ratio.
 display={}
 if apk is not None:
  display={'hw.lcd.width':720,'hw.lcd.height':1280,'hw.lcd.density':280}
  for key,value in display.items():
   config,count=re.subn(r'^'+re.escape(key)+r'\s*=.*$',key+' = '+str(value),config,flags=re.M)
   assert count==1
 p.write_text(config)
 serial='fixture-usb-'+uuid.uuid4().hex[:16]
 fixture={'state':state,'serial':serial,'physical_usb_verified':False,'host_queries':0,'device_connections':0,'test_display':display}
 bridge=server=None;binding=None;writers=set();log=(state/'owner.log').open('wb')
 async def request(reader):
  n=int(await reader.readexactly(4),16)
  if n>16384:raise ValueError('oversized fixture request')
  return await reader.readexactly(n)
 async def host(command):
  r,w=await asyncio.open_connection('127.0.0.1',5039)
  try:
   w.write(f'{len(command):04x}'.encode()+command);await w.drain()
   assert await r.readexactly(4)==b'OKAY'
   n=int(await r.readexactly(4),16);return await r.readexactly(n)
  finally:w.close();await w.wait_closed()
 async def proxy(reader,writer):
  writers.add(writer);remote=None;pumps=[]
  try:
   command=await request(reader)
   if command in [b'host:version',b'host:devices-l']:
    fixture['host_queries']+=1;body=await host(command)
    if command==b'host:devices-l':
     rows=[row.split() for row in body.decode().splitlines() if row.startswith(binding['serial']+'\t') or row.startswith(binding['serial']+' ')]
     assert len(rows)==1 and rows[0][1]=='device'
     tid=next(v for v in rows[0] if v.startswith('transport_id:'))
     body=f'{serial}\tdevice usb:fixture-1 product:emulator_fixture model:EmulatorFixture device:emulator_fixture {tid}\n'.encode()
    writer.write(b'OKAY'+f'{len(body):04x}'.encode()+body);await writer.drain();return
   if not command.startswith(b'host:transport-id:'):raise ValueError('unexpected fixture service')
   fixture['device_connections']+=1
   rr,remote=await asyncio.open_connection('127.0.0.1',5039)
   remote.write(f'{len(command):04x}'.encode()+command);await remote.drain()
   async def copy(source,destination):
    while data:=await source.read(65536):destination.write(data);await destination.drain()
   pumps=[asyncio.create_task(copy(reader,remote)),asyncio.create_task(copy(rr,writer))]
   await asyncio.wait(pumps,return_when=asyncio.FIRST_COMPLETED)
  except (Exception,asyncio.CancelledError):pass
  finally:
   for p in pumps:p.cancel()
   if pumps:await asyncio.gather(*pumps,return_exceptions=True)
   if remote:remote.close()
   writer.close();writers.discard(writer)
   try:await writer.wait_closed()
   except OSError:pass
 try:
  bridge=await asyncio.create_subprocess_exec(str(ROOT/'work/android/venv/bin/python'),'-u',str(ROOT/'integrations/android/bridge.py'),str(state/'runtime'),package,stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=log,limit=8<<20)
  assert (await message(bridge.stdout))['lifecycle']=='cancellation-ready-v1'
  bridge.stdin.write(b'{"start":true}\n');await bridge.stdin.drain();binding=await message(bridge.stdout)
  fixture['owner_binding']=binding
  # A cold boot can report boot_completed before System UI settles.
  # Give this disposable test runtime a bounded settling period, without
  # suppressing dialogs or changing production attachment behavior.
  await asyncio.sleep(30)
  fixture['cold_boot_settle_seconds']=30
  if apk is not None:
   fixture['animation_scales']={}
   for setting in ['window_animation_scale','transition_animation_scale','animator_duration_scale']:
    command=[str(ROOT/'work/android/sdk/platform-tools/adb'),'-P','5039','-s',binding['serial'],'shell','settings']
    configure=await asyncio.create_subprocess_exec(*command,'put','global',setting,'0',stdout=log,stderr=log)
    try:assert await asyncio.wait_for(configure.wait(),15)==0
    finally:
     if configure.returncode is None:configure.kill();await configure.wait()
    check=await asyncio.create_subprocess_exec(*command,'get','global',setting,stdout=asyncio.subprocess.PIPE,stderr=log)
    try:
     value,_=await asyncio.wait_for(check.communicate(),15);assert check.returncode==0 and value.strip()==b'0'
    finally:
     if check.returncode is None:check.kill();await check.wait()
    fixture['animation_scales'][setting]=0
   install=await asyncio.create_subprocess_exec(str(ROOT/'work/android/sdk/platform-tools/adb'),'-P','5039','-s',binding['serial'],'install','--no-streaming','-r',str(apk),stdout=log,stderr=log)
   try:assert await asyncio.wait_for(install.wait(),30)==0
   finally:
    if install.returncode is None:install.kill();await install.wait()
   fixture['installed_test_apk']=str(apk)
  # Controlled fixture preparation; the product helper does not force-stop apps.
  reset=await asyncio.create_subprocess_exec(str(ROOT/'work/android/sdk/platform-tools/adb'),'-P','5039','-s',binding['serial'],'shell','am','force-stop',package,stdout=asyncio.subprocess.DEVNULL,stderr=log)
  try:assert await asyncio.wait_for(reset.wait(),15)==0
  finally:
   if reset.returncode is None:reset.kill();await reset.wait()
  # Fixture owner handles only an observed ANR Wait button before product
  # admission. This is separately recorded and never extends product app scope.
  rows=inventory(await host(b'host:devices-l'))
  row=next(r for r in rows if r['serial']==binding['serial'])
  owner_transport=AttachedTransport('127.0.0.1:5039',binding['serial'],int(row['transport_id']),require_usb=False)
  await owner_transport.connect()
  try:
   mobile=Mobile(owner_transport)
   bridge.stdin.write(b'{"tool":"android_launch","arguments":{}}\n');await bridge.stdin.drain();await message(bridge.stdout)
   await asyncio.sleep(2)
   fixture['owner_anr_waits']=0
   for attempt in range(3):
    for observation in range(2):
     bridge.stdin.write(b'{"tool":"android_snapshot","arguments":{}}\n');await bridge.stdin.drain()
     try:snapshot=await message(bridge.stdout);break
     except RuntimeError as error:
      if 'Fresh native UI unavailable after three observations' not in str(error) or observation==1:raise
      (state/f'preparation-unavailable-{attempt}.png').write_bytes(await owner_transport.screenshot())
      fixture['preparation_read_retries']=fixture.get('preparation_read_retries',0)+1
      await asyncio.sleep(3)
    for index,artifact in enumerate(snapshot.get('artifacts',[])):
     data=base64.b64decode(artifact['data']);(state/f'preparation-{attempt}-{index}.bin').write_bytes(data)
    xml=ET.fromstring(base64.b64decode(snapshot['artifacts'][0]['data']))
    titles=[n.get('text','') for n in xml.iter('node')]
    if snapshot['interaction_available'] and (ready_text or ('Battery' if package=='com.android.settings' else 'Workflow input fixture')) in titles:break
    if attempt==2 or not any(t in ["System UI isn't responding","Settings isn't responding","Workflow Input Fixture isn't responding"] for t in titles):
     raise RuntimeError('Disposable fixture app did not become ready')
    buttons=[n for n in xml.iter('node') if n.get('package')=='android' and n.get('text')=='Wait' and n.get('resource-id')=='android:id/aerr_wait']
    assert len(buttons)==1
    x1,y1,x2,y2=map(int,re.fullmatch(r'\[(\d+),(\d+)\]\[(\d+),(\d+)\]',buttons[0].get('bounds')).groups())
    await mobile.tap((x1+x2)//2,(y1+y2)//2)
    fixture['owner_anr_waits']+=1
    await asyncio.sleep(5)
   fixture['owner_app_ready_before_product']=True
  finally:await owner_transport.disconnect()
  server=await asyncio.start_server(proxy,'127.0.0.1',0)
  fixture['address']='127.0.0.1:'+str(server.sockets[0].getsockname()[1])
  async def owner_call(tool, arguments=None):
   bridge.stdin.write((json.dumps({'tool':tool,'arguments':arguments or {}})+'\n').encode());await bridge.stdin.drain()
   result=await message(bridge.stdout);assert result['scope']['boot_id']==binding['boot_id'];return result
  async def owner_read():
   if package=='com.android.settings':await owner_call('android_battery')
   snapshot=await owner_call('android_snapshot')
   assert snapshot['interaction_available']
   return snapshot
  fixture['owner_read']=owner_read
  fixture['owner_call']=owner_call
  yield fixture
 except BaseException:
  if bridge and bridge.returncode is None and binding:
   # Diagnostics belong only to this disposable owner runtime.
   for label,args in [('last-anr',['dumpsys','activity','lastanr']),('device-events',['logcat','-b','events','-d','-t','1000']),('device-main',['logcat','-b','main','-b','system','-d','-t','1000'])]:
    process=await asyncio.create_subprocess_exec(str(ROOT/'work/android/sdk/platform-tools/adb'),'-P','5039','-s',binding['serial'],'shell',*args,stdout=asyncio.subprocess.PIPE,stderr=log)
    try:
     data,_=await asyncio.wait_for(process.communicate(),10);(state/(label+'.txt')).write_bytes(data[:2<<20])
    except TimeoutError:process.kill();await process.wait()
  raise
 finally:
  if server:server.close();await server.wait_closed()
  for writer in list(writers):writer.close()
  if bridge and bridge.returncode is None:
   bridge.stdin.close();await asyncio.wait_for(bridge.wait(),45)
  log.close()
  if bridge and bridge.returncode==0:
   if binding:
    try:os.kill(binding['emulator_pid'],0)
    except ProcessLookupError:pass
    else:raise RuntimeError('Fixture emulator did not exit; retaining AVD')
   shutil.rmtree(avd_home)
   fixture['owner_cleanup_verified']=True;fixture['test_copy_removed']=True
