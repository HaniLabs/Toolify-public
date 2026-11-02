#!/usr/bin/env python3
"""Product remote Android API over restricted SSH and real Cua emulator.
USB metadata is synthetic; this does not validate a separate physical host.
"""
import asyncio,datetime,hashlib,json,os,subprocess,xml.etree.ElementTree as ET
from android_remote_fixture import ROOT,RemoteService,remote_fixture

async def main():
 report={'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','physical_usb_verified':False,'scope':'Product remote capture through restricted loopback SSH and real Cua Android emulator; synthetic USB metadata, no separate physical host','checks':{}};checks=report['checks'];services=[];fixture=None
 protected=['.state/state.json','.state/owner.token','work/workflow']
 baseline={p:hashlib.sha256((ROOT/p).read_bytes()).digest() for p in protected}
 try:
  print('Starting owned Android runtime and SSH/USB metadata fixture',flush=True)
  async with remote_fixture() as fixture:
   try:
    for name in ['first','second']:
     s=RemoteService(fixture['state']/name,fixture['remote_config']);services.append(s);await s.start()
     await s.call('environment.put',id='usb',kind='android-remote',android_package='com.android.settings',android_remote=fixture['remote_target'],android_shared_device_assurance=True,native_operations=['android.battery.read'])
     await s.call('account.put',id='device',environment_id='usb',principals=['reader'],grants={'reader':['account.get','capture.get','evidence.search']})
    s,other=services
    s.reader=(await s.call('principal.token.create',principal='reader',expires_in_seconds=3600))['token']
    await s.call('account.get',token=s.reader,account_id='device')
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
    assert all(e['target_type']=='android-remote' for e in journal if e.get('target_id')==fixture['serial'])
    checks['remote_target_provenance']=True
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
    args=[str(ROOT/'work/workflow-android-remote'),'call','--url',s.url,'capture.get']
    cli=await asyncio.to_thread(subprocess.run,args,input=json.dumps({'account_id':'device','run_id':run}),capture_output=True,text=True,check=True,env=env)
    assert json.loads(cli.stdout)['state']=='completed'
    request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'capture_get','arguments':{'account_id':'device','run_id':run}}}
    mcp=await asyncio.to_thread(subprocess.run,[str(ROOT/'work/workflow-android-remote'),'mcp','--url',s.url],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True,env=env)
    assert not json.loads(mcp.stdout)['result'].get('isError');checks['cli_mcp']=True
    print('Building and validating agent-authored Go through fresh remote capture',flush=True)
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
    # Private ownership is persisted while public capture metadata omits SSH authority.
    private=json.loads((s.root/'state.json').read_text())
    owned=private['android_remote_ownership'][oldrun]
    assert owned['host_id']==fixture['remote_target']['host_id'] and owned['device_id']=='phone'
    public=await call('capture.get',run_id=oldrun)
    assert 'android_remote_ownership' not in public and 'address' not in public
    events=[json.loads(line) for line in (s.root/'evidence/events.jsonl').read_text().splitlines()]
    receipts=[e for e in events if e['run_id']==oldrun and e['kind']=='capture.cleanup_verified']
    assert receipts and receipts[-1]['data']['proof']['device_commands_issued'] is False
    checks['durable_private_ownership_and_no_command_cleanup_receipt']=True
    restarted=await call('capture.start');assert restarted['binding']['boot_id']==fixture['owner_binding']['boot_id']
    await call('account.disconnect');view=await call('account.get');assert view['account']['state']=='disconnected'
    await fixture['owner_read']();checks['account_disconnect_retains_external_device']=True
    admitted=await other.call('capture.start',account_id='device');await other.call('capture.stop',account_id='device',run_id=admitted['run_id']);checks['lease_released_to_other_service']=True
    print('Running actual Cua/browser Go broker regression',flush=True)
    report['status']='passed'
   finally:
    for service in services:await service.stop();service.log.close()
  # Browser regression runs only after emulator teardown to avoid host contention.
  browser=RemoteService(ROOT/'work'/('remote-browser-'+__import__('uuid').uuid4().hex[:10]),fixture['remote_config'])
  services.append(browser);await browser.start()
  try:
   regression_env=dict(os.environ,WORKFLOW_TOKEN=browser.token,WORKFLOW_URL=browser.url)
   process=await asyncio.create_subprocess_exec(str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/android-remote-browser.json'),env=regression_env)
   assert await process.wait()==0;checks['browser_go_regression']=True
  finally:await browser.stop();browser.log.close()
  checks['owner_runtime_cleanup']=fixture.get('owner_cleanup_verified') is True
  checks['test_generated_copy_removed']=fixture.get('test_copy_removed') is True
  assert all(checks.values())
 except BaseException as error:
  report['status']='failed';report['failure_type']=type(error).__name__;raise
 finally:
  report['main_files_preserved']=all(hashlib.sha256((ROOT/p).read_bytes()).digest()==digest for p,digest in baseline.items())
  if not report['main_files_preserved']:report['status']='failed'
  if fixture:report['fixture']={k:v for k,v in fixture.items() if k in ['physical_usb_verified','host_queries','device_connections','owner_cleanup_verified','test_copy_removed']}
  (ROOT/'outputs/android-remote-capture-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed'
 print(json.dumps({'status':report['status'],'checks':len(checks),'physical_usb_verified':False}))

if __name__=='__main__':asyncio.run(main())
