#!/usr/bin/env python3
"""Product USB-path verification against explicit emulator-backed USB metadata.
Physical USB remains unverified. No production emulator fallback is enabled.
"""
import asyncio,datetime,json,os,pathlib,secrets,signal,socket,subprocess,time,uuid,urllib.request,urllib.error,xml.etree.ElementTree as ET
from android_usb_fixture import ROOT,usb_fixture

class Service:
 def __init__(self,root,address,binary=None,request_timeout=125):
  self.binary=binary or ROOT/'work/workflow-android-usb';self.request_timeout=request_timeout
  self.root=root;root.mkdir(mode=0o700);self.address=address;self.process=None;self.log=(root/'service.log').open('w')
  with socket.socket() as s:s.bind(('127.0.0.1',0));self.port=s.getsockname()[1]
  self.url=f'http://127.0.0.1:{self.port}';self.reader=secrets.token_hex(32)
  p=root/'principals.json';p.write_text(json.dumps({self.reader:'reader'}));p.chmod(0o600)
 async def start(self):
  self.process=subprocess.Popen([str(self.binary),'serve','--state',str(self.root),'--addr',f'127.0.0.1:{self.port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--android-python',str(ROOT/'work/android/venv/bin/python'),'--android-usb-bridge',str(ROOT/'integrations/android/attached_bridge.py'),'--android-adb-address',self.address],stdout=self.log,stderr=self.log)
  for _ in range(100):
   try:self.token=(self.root/'owner.token').read_text().strip();await self.call('capabilities');return
   except Exception:
    if self.process.poll() is not None:raise RuntimeError('private service exited')
    await asyncio.sleep(.1)
  raise RuntimeError('private service not ready')
 async def call(self,op,token=None,**args):
  def request():
   req=urllib.request.Request(self.url+'/v1/call',data=json.dumps({'operation':op,'arguments':args}).encode(),headers={'Authorization':'Bearer '+(token or self.token),'Content-Type':'application/json'})
   try:
    with urllib.request.urlopen(req,timeout=self.request_timeout) as response:return json.load(response)['result']
   except urllib.error.HTTPError as e:raise RuntimeError(e.read().decode()) from e
  return await asyncio.to_thread(request)
 async def stop(self,kill=False):
  if self.process and self.process.poll() is None:
   self.process.kill() if kill else self.process.terminate()
   await asyncio.to_thread(self.process.wait,45)
 async def reject(self,op,**args):
  try:await self.call(op,**args)
  except RuntimeError:return
  raise AssertionError('Unexpected acceptance: '+op)

async def main():
 report={'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','physical_usb_verified':False,'scope':'Product USB path through explicitly synthetic USB metadata around actual Cua Android emulator','checks':{}};checks=report['checks'];services=[];fixture=None
 try:
  print('Starting owned Android runtime and USB metadata fixture',flush=True)
  async with usb_fixture() as fixture:
   try:
    for name in ['first','second']:
     s=Service(fixture['state']/name,fixture['address']);services.append(s);await s.start()
     await s.call('environment.put',id='usb',kind='android-usb',android_package='com.android.settings',android_usb_serial=fixture['serial'],android_shared_device_assurance=True,native_operations=['android.battery.read'])
     await s.call('account.put',id='device',environment_id='usb',principals=['reader'],grants={'reader':['account.get','capture.get','evidence.search']})
    s,other=services
    async def call(op,**args):return await s.call(op,account_id='device',**args)
    expected={'android_ui':{'package':'com.android.settings','nodes':[{'text':'Battery percentage'},{'text':'Battery usage'}]}}
    task=await call('task.create',description='Read the Android battery page with native outcome evidence.',expected=expected,max_actions=50)
    task=await call('task.start',task_id=task['id']);run=task['run_id'];report['task_id']=task['id']
    await other.reject('capture.start',account_id='device');checks['cross_service_serial_lease']=True
    async def action(tool,**args):return await call('task.action',task_id=task['id'],tool=tool,arguments=args)
    async def snap(toolcall,label):
     for attempt in range(4):
      try:
       value=await toolcall('android_snapshot');raw=await call('evidence.artifact',event_ref=value['artifacts'][0]);xml=ET.fromstring(raw['text'])
       if any('responding' in n.get('text','') for n in xml.iter('node')):
        raise AssertionError('Android system dialog blocks scoped app interaction')
       if value['result']['interaction_available'] and any(n.get('text')==label for n in xml.iter('node')):return value,xml
      except RuntimeError:
       if attempt==3:raise
      await asyncio.sleep(2)
     raise AssertionError('Expected UI unavailable: '+label)
    print('Exercising product capture, encrypted evidence and paused takeover',flush=True)
    await action('android_launch');await asyncio.sleep(2)
    before,xml=await snap(action,'Battery')
    node=next(n for n in xml.iter('node') if n.get('text')=='Battery' and n.get('workflow-ref'))
    await action('android_tap',snapshot_id=before['result']['snapshot_id'],ref=node.get('workflow-ref'));await asyncio.sleep(2)
    after,xml=await snap(action,'Battery percentage')
    read=await action('android_battery');discovery=read['evidence_ref']
    await s.reject('evidence.artifact',token=s.reader,account_id='device',event_ref=after['artifacts'][0]);checks['protected_native_artifact_grants']=True
    journal=[json.loads(line) for line in (s.root/'evidence/events.jsonl').read_text().splitlines()]
    assert all(e['target_type']=='android-usb' for e in journal if e.get('target_id')==fixture['serial'])
    checks['usb_target_provenance']=True
    paused=await call('task.takeover',task_id=task['id'],reason='Verify owner takeover on the same external attachment.');assert paused['task']['state']=='paused'
    await s.reject('task.action',account_id='device',task_id=task['id'],tool='android_launch',arguments={})
    owned=await call('task.operator_action',task_id=task['id'],tool='android_snapshot',arguments={});assert owned['result']['scope']['boot_id']==fixture['owner_binding']['boot_id']
    resumed=await call('task.continue',task_id=task['id']);assert resumed['state']=='running'
    final,xml=await snap(action,'Battery percentage');completed=await call('task.complete',task_id=task['id'],outcome_evidence=final['evidence_ref']);assert completed['state']=='completed'
    checks['task_takeover_continue_and_protected_outcome']=True
    assert (await call('capture.get',run_id=run))['state']=='completed'
    await fixture['owner_read']();checks['stop_preserves_external_device_and_server']=True
    # Public CLI and MCP see the same durable product capture.
    env=dict(os.environ,WORKFLOW_TOKEN=s.token)
    args=[str(ROOT/'work/workflow-android-usb'),'call','--url',s.url,'capture.get']
    cli=await asyncio.to_thread(subprocess.run,args,input=json.dumps({'account_id':'device','run_id':run}),capture_output=True,text=True,check=True,env=env)
    assert json.loads(cli.stdout)['state']=='completed'
    request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'capture_get','arguments':{'account_id':'device','run_id':run}}}
    mcp=await asyncio.to_thread(subprocess.run,[str(ROOT/'work/workflow-android-usb'),'mcp','--url',s.url],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True,env=env)
    assert not json.loads(mcp.stdout)['result'].get('isError');checks['cli_mcp']=True
    print('Building and validating agent-authored Go through fresh USB-path capture',flush=True)
    version=await call('workflow.create',name='usb-battery',mode='application-api',transport='native',read_only=True,timeout_seconds=15,allowed_origins=[],operations=['android.battery.read'],evidence=[discovery],source=(ROOT/'examples/androidbattery/workflow.go').read_text())
    version=await call('workflow.build',version_id=version['id'])
    started=await call('capture.start');validation_run=started['run_id']
    async def validation_action(tool,**args):return await call('capture.action',run_id=validation_run,tool=tool,arguments=args)
    level=json.loads((await call('evidence.artifact',event_ref=(await validation_action('android_battery'))['artifacts'][0]))['text'])['level']
    snapshot,xml=await snap(validation_action,'Battery percentage')
    cases=[{'input':{'field':field},'expected':{'value':level if field=='percent' else level==100},'outcome_evidence':snapshot['evidence_ref'],'native_outcome':'android.battery.'+field} for field in ['percent','full']]
    version=await call('workflow.validate',version_id=version['id'],cases=cases);assert version['validated']
    await call('capture.stop',run_id=validation_run)
    job=await call('workflow.run',version_id=version['id'],input={'field':'percent'})
    for _ in range(200):
     job=await call('job.get',job_id=job['id'])
     if job['state'] not in ['queued','running']:break
     await asyncio.sleep(.1)
    assert job['state']=='completed' and job['result']['output']=={'value':level},job
    report['version_id']=version['id'];report['job_id']=job['id'];checks['fresh_ui_native_go_validation_and_job']=True
    print('Checking coordinator death, owner cleanup assurance and device retention',flush=True)
    interrupted=await call('capture.start');oldrun=interrupted['run_id']
    await call('capture.action',run_id=oldrun,tool='android_battery',arguments={})
    await s.stop(kill=True);await s.start()
    record=await call('capture.get',run_id=oldrun);assert record['state']=='interrupted' and record['cleanup_error']
    await s.reject('capture.start',account_id='device')
    await s.reject('capture.verify_cleanup',account_id='device',run_id=oldrun)
    # Inspect the device through its separate fixture owner before readiness assurance.
    await fixture['owner_read']()
    # Wait for the original helper's parent-death cleanup and kernel lease release.
    for attempt in range(40):
     try:receipt=await call('capture.verify_cleanup',run_id=oldrun,device_ready_assurance=True);break
     except RuntimeError:
      if attempt==39:raise
      await asyncio.sleep(.1)
    assert receipt['state']=='interrupted' and receipt['cleanup_error'] and receipt.get('cleanup_verification')
    await fixture['owner_read']();checks['restart_fence_owner_assurance_no_replay']=True
    # Unexpected helper death must interrupt a live capture and retain its fence.
    lost=await call('capture.start');lostrun=lost['run_id']
    os.kill(lost['binding']['control_pid'],signal.SIGKILL)
    for _ in range(100):
     record=await call('capture.get',run_id=lostrun)
     if record['state'] not in ['starting','running']:break
     await asyncio.sleep(.1)
    assert record['state']=='interrupted' and record['cleanup_error'],record
    await s.reject('capture.start',account_id='device')
    await other.reject('capture.start',account_id='device')
    await fixture['owner_read']()
    receipt=await call('capture.verify_cleanup',run_id=lostrun,device_ready_assurance=True)
    assert receipt.get('cleanup_verification')
    checks['live_helper_death_fenced_and_owner_recovered']=True
    restarted=await call('capture.start');assert restarted['binding']['boot_id']==fixture['owner_binding']['boot_id']
    await call('account.disconnect');view=await call('account.get');assert view['account']['state']=='disconnected'
    await fixture['owner_read']();checks['account_disconnect_retains_external_device']=True
    other_state=json.loads((other.root/'state.json').read_text())
    for record in other_state['captures'].values():
     if record.get('cleanup_error') and not record.get('cleanup_verification'):
      await fixture['owner_read']()
      await other.call('capture.verify_cleanup',account_id='device',run_id=record['run_id'],device_ready_assurance=True)
    admitted=await other.call('capture.start',account_id='device');await other.call('capture.stop',account_id='device',run_id=admitted['run_id']);checks['lease_released_to_other_service']=True
    print('Running actual Cua/browser Go broker regression',flush=True)
    regression_env=dict(os.environ,WORKFLOW_TOKEN=s.token,WORKFLOW_URL=s.url)
    process=await asyncio.create_subprocess_exec(str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/android-usb-browser-regression.json'),env=regression_env)
    assert await process.wait()==0;checks['browser_go_regression']=True
    report['status']='passed'
   finally:
    for service in services:await service.stop();service.log.close()
  checks['owner_runtime_cleanup']=fixture.get('owner_cleanup_verified') is True
  checks['test_generated_copy_removed']=fixture.get('test_copy_removed') is True
 except BaseException as error:
  report['status']='failed';report['failure_type']=type(error).__name__;raise
 finally:
  if fixture:report['fixture']={k:str(v) if isinstance(v,pathlib.Path) else v for k,v in fixture.items() if not callable(v)}
  (ROOT/'outputs/android-usb-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'checks':len(checks),'physical_usb_verified':False}))

if __name__=='__main__':asyncio.run(main())
