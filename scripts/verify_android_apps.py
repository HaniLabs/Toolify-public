#!/usr/bin/env python3
"""Real owner APK import, Cua app data persistence and two-AVD isolation."""
import asyncio,base64,datetime,fcntl,hashlib,json,os,pathlib,re,shutil,subprocess,uuid,xml.etree.ElementTree as ET
from verify_android_usb import Service
from client import ROOT
PACKAGE='org.workflow.persistencefixture'
APK=ROOT/'work/android/persistence-fixture/input-fixture.apk'
BINARY=pathlib.Path(os.environ.get('WORKFLOW_ANDROID_APK_BINARY',str(ROOT/'work/workflow-android-apk')))

class LocalService(Service):
 async def start(self):
  self.process=subprocess.Popen([str(self.binary),'serve','--state',str(self.root),'--addr',f'127.0.0.1:{self.port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--android-python',str(ROOT/'work/android/venv/bin/python'),'--android-bridge',str(ROOT/'integrations/android/bridge.py')],stdout=self.log,stderr=self.log)
  for _ in range(100):
   try:self.token=(self.root/'owner.token').read_text().strip();await self.call('capabilities');return
   except Exception:
    if self.process.poll() is not None:raise RuntimeError('private service exited')
    await asyncio.sleep(.1)
  raise RuntimeError('private service not ready')

async def verify_interfaces(s,spec):
 env=dict(os.environ,WORKFLOW_TOKEN=s.token)
 cli=await asyncio.to_thread(subprocess.run,[str(s.binary),'call','--url',s.url,'android.app.import'],input=json.dumps(spec),capture_output=True,text=True,env=env,check=True)
 assert json.loads(cli.stdout)['sha256']==spec['sha256']
 request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'android_app_import','arguments':spec}}
 mcp=await asyncio.to_thread(subprocess.run,[str(s.binary),'mcp','--url',s.url],input=json.dumps(request)+'\n',capture_output=True,text=True,env=env,check=True)
 result=json.loads(mcp.stdout)['result'];assert not result.get('isError')
 assert spec['sha256'] in json.dumps(result)
 return True

def seed_environment(root,env):
 seed=ROOT/'work/android/cua-home/android-avd/workflow-android-verification.avd'
 home=root/'android'/env/'android-avd';home.mkdir(parents=True);avd=home/'workflow-device.avd'
 with (ROOT/'work/android/verification.lock').open('a') as lock:
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);subprocess.run(['/bin/cp','-cR',str(seed),str(avd)],check=True)
 for path in avd.glob('*.lock'):
  shutil.rmtree(path) if path.is_dir() and not path.is_symlink() else path.unlink()
 (home/'workflow-device.ini').write_text('avd.ini.encoding=UTF-8\npath='+str(avd)+'\ntarget=android-34\n')
 path=avd/'config.ini';config=path.read_text().replace('workflow-android-verification','workflow-device')
 for key,value in {'hw.lcd.width':720,'hw.lcd.height':1280,'hw.lcd.density':280}.items():
  config,count=re.subn(r'^'+re.escape(key)+r'\s*=.*$',key+' = '+str(value),config,flags=re.M);assert count==1
 path.write_text(config)
 return home

async def main():
 os.umask(0o077);state=ROOT/'work'/('android-apps-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 s=LocalService(state/'product','',binary=BINARY,request_timeout=395);active={};homes=[];clean=True
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','binary_sha256':hashlib.sha256(BINARY.read_bytes()).hexdigest(),'state_directory':str(state),'scope':'Real owned Cua emulators, signed local fixture and observed app data; no phone, authentication or general APK compatibility proof','checks':{}};checks=report['checks']
 digest=hashlib.sha256(APK.read_bytes()).hexdigest();spec={'source_path':str(APK),'sha256':digest,'package':PACKAGE}
 async def call(account,op,**args):return await s.call(op,account_id=account,**args)
 async def start(account):
  print('Starting '+account,flush=True);value=await call(account,'capture.start');active[account]=value['run_id'];assert value['binding']['apk_sha256']==digest
  await asyncio.sleep(30)
  await action(account,'android_launch');return value
 async def action(account,tool,**args):return await call(account,'capture.action',run_id=active[account],tool=tool,arguments=args)
 async def observe(account):
  # A fresh read-only observation may follow a timed-out UI dump; never replay
  # input or installation. Keep each failure visible in the protected journal.
  for attempt in range(3):
   try:result=await action(account,'android_snapshot');break
   except RuntimeError:
    if attempt==2:raise
    report['fresh_snapshot_retries']=report.get('fresh_snapshot_retries',0)+1
    await asyncio.sleep(2)
  assert result['result']['interaction_available'];raw=await call(account,'evidence.artifact',event_ref=result['artifacts'][0]);return result,ET.fromstring(raw['text'])
 def node(tree,description):
  found=[n for n in tree.iter('node') if n.get('content-desc')==description and n.get('workflow-ref')];assert len(found)==1;return found[0]
 async def stop(account):
  rid=active[account];await call(account,'capture.stop',run_id=rid);record=await call(account,'capture.get',run_id=rid);assert record['state']=='completed' and not record.get('cleanup_error');del active[account]
 try:
  await s.start()
  await s.reject('android.app.import',token=s.reader,**spec)
  await s.reject('android.app.import',**dict(spec,sha256='f'*64))
  await s.reject('android.app.import',**dict(spec,package='org.example.wrong'))
  checks['owner_digest_and_manifest_checks']=True
  imported=await s.call('android.app.import',**spec);assert imported['sha256']==digest and imported['signer_sha256'] and imported['package']==PACKAGE
  assert await s.call('android.app.import',**spec)==imported
  report['imported_apk']=imported;checks['signed_private_snapshot_and_idempotent_import']=True
  checks['cli_mcp_import']=await verify_interfaces(s,spec)
  stored=s.root/'android-apps'/(digest+'.apk');assert stored.stat().st_mode&0o777==0o600 and hashlib.sha256(stored.read_bytes()).hexdigest()==digest
  for account in ['a','b']:
   env='app-'+account
   await s.call('environment.put',id=env,kind='android-emulator',android_package=PACKAGE,android_apk_sha256=digest)
   await s.call('account.put',id=account,environment_id=env,principals=['reader'])
   homes.append(seed_environment(s.root,env))
  await s.reject('environment.put',id='usb',kind='android-usb',android_package=PACKAGE,android_apk_sha256=digest,android_usb_serial='unattached-test',android_shared_device_assurance=True)
  await s.reject('environment.put',id='app-a',kind='android-emulator',android_package=PACKAGE,android_apk_sha256=digest)
  checks['immutable_owned_emulator_only_binding']=True
  first=await start('a');assert first['binding']['provisioning']=='installed'
  v,tree=await observe('a');assert node(tree,'Persisted note').get('text')=='No saved note'
  await action('a','android_tap',snapshot_id=v['result']['snapshot_id'],ref=node(tree,'New local note').get('workflow-ref'))
  v,tree=await observe('a');await action('a','android_type',snapshot_id=v['result']['snapshot_id'],ref=node(tree,'New local note').get('workflow-ref'),text='Account A retained note')
  v,tree=await observe('a');await action('a','android_tap',snapshot_id=v['result']['snapshot_id'],ref=node(tree,'Save local note').get('workflow-ref'))
  v,tree=await observe('a');assert node(tree,'Persisted note').get('text')=='Account A retained note';report['write_outcome']=v['evidence_ref'];checks['installed_app_cua_write_and_observed_outcome']=True
  await stop('a');await s.stop();await s.start()
  again=await start('a');assert again['binding']['provisioning']=='retained' and again['binding']['boot_id']!=first['binding']['boot_id']
  v,tree=await observe('a');assert node(tree,'Persisted note').get('text')=='Account A retained note';report['retained_outcome']=v['evidence_ref']
  image=await call('a','evidence.artifact',event_ref=v['images'][0]);(ROOT/'outputs/android-app-retained.png').write_bytes(base64.b64decode(image['data']))
  checks['app_data_survives_cold_boot_and_service_restart']=True
  await s.reject('evidence.artifact',token=s.reader,account_id='a',event_ref=v['artifacts'][0]);checks['protected_app_evidence']=True
  await stop('a')
  second=await start('b');assert second['binding']['provisioning']=='installed'
  v,tree=await observe('b');assert node(tree,'Persisted note').get('text')=='No saved note';report['isolated_outcome']=v['evidence_ref'];checks['second_account_has_independent_app_data']=True
  # Repeated fixed app identity checks occur before every public action. The
  # package/digest appears in protected action scope as well as capture binding.
  assert v['result']['scope']['apk_sha256']==digest;checks['action_scope_contains_installed_digest']=True
  await stop('b');checks['captures_cleanly_closed']=True
  print('Running real browser/Go regression',flush=True)
  regression=await asyncio.create_subprocess_exec(str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/android-app-browser-regression.json'),env=dict(os.environ,WORKFLOW_TOKEN=s.token,WORKFLOW_URL=s.url))
  assert await regression.wait()==0;checks['browser_go_regression']=True
  report['status']='passed'
 except BaseException as error:
  report['status']='failed';report['failure_type']=type(error).__name__;raise
 finally:
  for account in list(active):
   try:await stop(account)
   except Exception:clean=False
  try:await s.stop()
  except Exception:clean=False
  s.log.close()
  state_file=s.root/'state.json'
  if state_file.exists():
   for record in json.loads(state_file.read_text()).get('captures',{}).values():
    if record.get('state') in ('running','starting') or record.get('cleanup_error'):clean=False
  if clean:
   # Delete only these newly created test AVD directories after joined cleanup.
   for home in homes:shutil.rmtree(home)
  checks['test_avd_copies_removed']=clean and all(not home.exists() for home in homes)
  if not clean:report['status']='failed'
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();(ROOT/'outputs/android-app-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'checks':checks}))
if __name__=='__main__':asyncio.run(main())
