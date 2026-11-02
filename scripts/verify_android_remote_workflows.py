#!/usr/bin/env python3
"""Remote catalog workflows over real local SSH and Cua; synthetic USB metadata."""
import asyncio,base64,copy,datetime,hashlib,json,os,pathlib,subprocess,xml.etree.ElementTree as ET
from android_remote_fixture import ROOT,RemoteService,remote_fixture
PACKAGE='org.workflow.catalogfixture'
BINARY=pathlib.Path(os.environ.get('WORKFLOW_ANDROID_BINARY',ROOT/'work/workflow'))
POLICY={'operation':'android.catalog.lookup','argument':'query','reset':{'class':'android.widget.Button','content_description':'Reset query'},'input':{'class':'android.widget.EditText','content_description':'Catalog query'},'submit':{'class':'android.widget.Button','content_description':'Search catalog'},'outcome':{'class':'android.widget.TextView','content_description':'Catalog result'},'outcome_argument':'query','max_input_bytes':200,'max_calls':1,'read_only_assurance':'Reset only clears this local query. Search filters static catalog data and displays a result; it does not change business state.'}
GRANTS=['account.get','capture.get','workflow.create','workflow.build','workflow.validate','workflow.run','workflow.get','job.get','schedule.create','schedule.get','evidence.search']

def node(tree,desc):
 found=[n for n in tree.iter('node') if n.get('content-desc')==desc and n.get('workflow-ref')]
 assert len(found)==1,(desc,len(found));return found[0]

async def main():
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','physical_usb_verified':False,'binary_sha256':hashlib.sha256(BINARY.read_bytes()).hexdigest(),'checks':{}};checks=report['checks'];fixture=s=None;run=None
 preserved=['.state/state.json','.state/owner.token','work/workflow']
 baseline={f:hashlib.sha256((ROOT/f).read_bytes()).digest() for f in preserved}
 try:
  print('Starting disposable native catalog fixture',flush=True)
  async with remote_fixture(PACKAGE,ROOT/'work/android/catalog-fixture/input-fixture.apk','Workflow catalog') as fixture:
   try:
    s=RemoteService(fixture['state']/'product',fixture['remote_config'],binary=BINARY,request_timeout=905);await s.start()
    await s.call('environment.put',id='catalog',kind='android-remote',android_package=PACKAGE,android_remote=fixture['remote_target'],android_shared_device_assurance=True,android_policy=POLICY)
    await s.call('account.put',id='device',environment_id='catalog',principals=['reader'],grants={'reader':GRANTS},interactive_operations={'reader':[POLICY['operation']]})
    s.reader=(await s.call('principal.token.create',principal='reader',expires_in_seconds=7200))['token']
    await s.call('account.get',token=s.reader,account_id='device')
    async def call(op,**args):return await s.call(op,account_id='device',**args)
    async def observe():
     v=await call('capture.action',run_id=run,tool='android_snapshot',arguments={})
     assert v['result']['interaction_available'];raw=await call('evidence.artifact',event_ref=v['artifacts'][0]);return v,ET.fromstring(raw['text'])
    async def discover(query):
     nonlocal run
     started=await call('capture.start');run=started['run_id']
     async def act(tool,v,n=None,**extra):
      args={'snapshot_id':v['result']['snapshot_id'],**extra}
      if n is not None:args['ref']=n.get('workflow-ref')
      return await call('capture.action',run_id=run,tool=tool,arguments=args)
     try:
      await call('capture.action',run_id=run,tool='android_launch',arguments={})
      v,tree=await observe();await act('android_tap',v,node(tree,'Reset query'))
      v,tree=await observe();assert node(tree,'Catalog query').get('text')==''
      await act('android_tap',v,node(tree,'Catalog query'));v,tree=await observe()
      if query:await act('android_type',v,node(tree,'Catalog query'),text=query);v,tree=await observe()
      assert node(tree,'Catalog query').get('text')==query
      await act('android_tap',v,node(tree,'Search catalog'));v,tree=await observe()
      result=json.loads(node(tree,'Catalog result').get('text'));assert result['query']==query
      png=await call('evidence.artifact',event_ref=v['images'][0]);(ROOT/('outputs/android-remote-go-outcome-'+query+'.png')).write_bytes(base64.b64decode(png['data']))
      return {'input':{'query':query},'expected':result,'outcome_evidence':v['evidence_ref']}
     finally:await call('capture.stop',run_id=run);run=None
    discovery=await discover('tea');report['discovery']=discovery
    (ROOT/'outputs/android-remote-go-discovery.json').write_text(json.dumps(discovery,indent=2)+'\n')
    print('Native catalog discovery ready; reusing previously agent-authored Go for regression',flush=True)
    source=ROOT/'examples/androidcatalog/workflow.go'
    assert source.is_file(),'Previously agent-authored Go source required'
    report['source_sha256']=hashlib.sha256(source.read_bytes()).hexdigest()
    spec={'name':'android-catalog','mode':'interactive','transport':'cua','read_only':True,'timeout_seconds':120,'operations':[POLICY['operation']],'evidence':[discovery['outcome_evidence']],'source':source.read_text()}
    try:await call('workflow.create',token=s.reader,**spec)
    except RuntimeError as e:assert 'Android discovery admission requires evidence.artifact permission' in str(e)
    else:raise AssertionError('Protected discovery admitted without artifact grant')
    checks['discovery_artifact_grant_required']=True
    await call('account.access',principals=['reader'],grants={'reader':GRANTS+['evidence.artifact']},interactive_operations={'reader':[POLICY['operation']]})
    version=await call('workflow.create',token=s.reader,**spec);version=await call('workflow.build',token=s.reader,version_id=version['id']);report['version_id']=version['id']
    checks['protected_discovery_and_agent_source_admitted']=True
    print('Collecting distinct native outcomes for fresh Go comparison',flush=True)
    cases=[await discover(q) for q in ['tea','coffee','no-match']]
    await s.reject('workflow.validate',token=s.reader,account_id='device',version_id=version['id'],cases=[cases[0],cases[0]])
    forged=copy.deepcopy(cases);forged[0]['expected']['total_stock']=-1
    await s.reject('workflow.validate',token=s.reader,account_id='device',version_id=version['id'],cases=forged)
    checks['duplicate_and_forged_outcomes_refused']=True
    print('Executing sandboxed Go with three independent fresh native comparisons',flush=True)
    prior_runs=set(json.loads((s.root/'state.json').read_text())['captures'])
    validating=asyncio.create_task(call('workflow.validate',token=s.reader,version_id=version['id'],cases=cases))
    for _ in range(4000):
     state=json.loads((s.root/'state.json').read_text())
     candidates=[r for rid,r in state['captures'].items() if rid not in prior_runs and r['state']=='running']
     if candidates:
      try:await call('capture.action',run_id=candidates[0]['run_id'],tool='android_snapshot',arguments={})
      except RuntimeError as e:assert 'reserved' in str(e)
      else:raise AssertionError('Validation capture published without reservation')
      checks['validation_reserved_before_publication']=True;break
     if validating.done():break
     await asyncio.sleep(.05)
    version=await validating;assert version['validated'] and checks.get('validation_reserved_before_publication');checks['three_fresh_go_comparisons']=True
    state=json.loads((s.root/'state.json').read_text())
    validation_runs={ref.split('/')[0] for v in version['validation'] for ref in v.get('interactive_evidence',[])}
    assert len(validation_runs)==3 and all(state['captures'][r]['state']=='completed' for r in validation_runs)
    checks['independent_validation_captures_drained']=True
    await s.stop();await s.start();checks['service_restart']=True
    async def wait_job(job):
     for _ in range(900):
      job=await call('job.get',job_id=job['id'])
      if job['state'] not in ['queued','running']:return job
      await asyncio.sleep(.25)
     raise RuntimeError('Bounded job wait expired')
    print('Checking held-out delegated execution, public interfaces and scheduling',flush=True)
    # Routine operation permission is independent of raw artifact retrieval.
    await call('account.access',principals=['reader'],grants={'reader':GRANTS},interactive_operations={'reader':[POLICY['operation']]})
    held=await wait_job(await call('workflow.run',token=s.reader,version_id=version['id'],input={'query':'mug'}))
    assert held['state']=='completed' and held['result']['output']=={'query':'mug','items':[{'name':'Ceramic mug','stock':2}],'total_stock':2},held
    report['held_out_job_id']=held['id'];checks['held_out_after_restart_without_artifact_grant']=True
    env=dict(os.environ,WORKFLOW_TOKEN=s.reader)
    cli=await asyncio.to_thread(subprocess.run,[str(BINARY),'call','--url',s.url,'job.get'],input=json.dumps({'account_id':'device','job_id':held['id']}),capture_output=True,text=True,env=env,check=True)
    assert json.loads(cli.stdout)['state']=='completed'
    request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'job_get','arguments':{'account_id':'device','job_id':held['id']}}}
    mcp=await asyncio.to_thread(subprocess.run,[str(BINARY),'mcp','--url',s.url],input=json.dumps(request)+'\n',capture_output=True,text=True,env=env,check=True)
    assert not json.loads(mcp.stdout)['result'].get('isError');checks['cli_mcp']=True
    bad=await wait_job(await call('workflow.run',token=s.reader,version_id=version['id'],input={'query':'é'}));assert bad['state']=='failed';checks['unsupported_input_fails_job']=True
    due=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=2)).isoformat().replace('+00:00','Z')
    schedule=await call('schedule.create',token=s.reader,version_id=version['id'],input={'query':'coffee'},next=due,interval_seconds=0)
    for _ in range(900):
     current=await call('schedule.get',schedule_id=schedule['id'])
     if current.get('last_job'):break
     await asyncio.sleep(.25)
    else:raise RuntimeError('Schedule was not dispatched')
    scheduled=await wait_job({'id':current['last_job']});assert scheduled['state']=='completed' and scheduled['result']['output']['query']=='coffee';checks['scheduled_execution']=True
    print('Checking live workflow reservation, cancellation and revocation',flush=True)
    async def running_capture(job):
     for _ in range(400):
      job=await call('job.get',job_id=job['id'])
      if job.get('capture_run_id'):
       capture=await call('capture.get',run_id=job['capture_run_id'])
       if capture['state']=='running':return job
      if job['state'] not in ['queued','running']:raise AssertionError(job['state'])
      await asyncio.sleep(.05)
     raise RuntimeError('No confirmed live capture')
    job=await running_capture(await call('workflow.run',token=s.reader,version_id=version['id'],input={'query':'tea'}))
    try:await call('capture.action',run_id=job['capture_run_id'],tool='android_snapshot',arguments={})
    except RuntimeError as e:assert 'reserved' in str(e)
    else:raise AssertionError('Workflow capture was not reserved')
    checks['live_capture_reservation']=True
    cancel_uncertain=False
    try:await call('job.cancel',job_id=job['id'])
    except RuntimeError as e:
     assert 'canceled job capture cleanup remains unverified' in str(e);cancel_uncertain=True
    assert (await call('capture.get',run_id=job['capture_run_id']))['state'] not in ['running','starting'];checks['cancel_joins_capture']=True
    canceled=await call('capture.get',run_id=job['capture_run_id'])
    assert cancel_uncertain==bool(canceled.get('cleanup_error') and not canceled.get('cleanup_verification'))
    if cancel_uncertain:
     await s.reject('capture.start',account_id='device');checks['cancel_uncertainty_fences_new_capture']=True
     await fixture['owner_read']()
     receipt=await call('capture.verify_cleanup',run_id=job['capture_run_id'],device_ready_assurance=True)
     assert receipt.get('cleanup_verification');checks['cancel_uncertainty_owner_recovered']=True
    future=await call('schedule.create',token=s.reader,version_id=version['id'],input={'query':'tea'},next=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat(),interval_seconds=0)
    job=await running_capture(await call('workflow.run',token=s.reader,version_id=version['id'],input={'query':'coffee'}))
    revision=(await call('account.get'))['account']['revision']
    revoke_uncertain=False
    try:await call('account.revoke',principal='reader',expected_revision=revision)
    except RuntimeError as e:
     assert 'account policy committed; cleanup remains fenced' in str(e);revoke_uncertain=True
    account=(await call('account.get'))['account'];assert 'reader' not in account['principals']
    if revoke_uncertain:
     assert account['change_pending']
     interrupted=json.loads((s.root/'state.json').read_text())['captures'][job['capture_run_id']];assert interrupted.get('cleanup_error')
     await fixture['owner_read']()
     receipt=await call('capture.verify_cleanup',run_id=job['capture_run_id'],device_ready_assurance=True)
     assert receipt.get('cleanup_verification');checks['revocation_uncertainty_owner_recovered']=True
    assert not (await call('schedule.get',schedule_id=future['id']))['enabled']
    assert (await call('capture.get',run_id=job['capture_run_id']))['state'] not in ['running','starting']
    await s.reject('workflow.run',token=s.reader,account_id='device',version_id=version['id'],input={'query':'mug'});checks['revocation_drains_and_refuses_future_run']=True
    await fixture['owner_read']();checks['external_device_retained']=True
    print('Exercising actual owner console input and same-session Continue over SSH',flush=True)
    expected_result={'query':'console','items':[],'total_stock':0}
    task=await call('task.create',description='Search the remote catalog in the operator console.',expected={'android_ui':{'package':PACKAGE,'nodes':[{'content_description':'Catalog result','text':json.dumps(expected_result,separators=(',',':'))}]}},max_actions=50)
    task=await call('task.start',task_id=task['id']);console_run=task['run_id']
    await call('task.action',task_id=task['id'],tool='android_launch',arguments={})
    await call('task.takeover',task_id=task['id'],reason='Verify local owner console controls on the exact remote session.')
    ready=ROOT/'work/android-remote-console-ready.json';ready.write_text(json.dumps({'url':s.url,'state_directory':str(s.root)}));ready.chmod(0o600)
    ui=await asyncio.create_subprocess_exec(str(ROOT/'work/verify-android-remote-console'))
    assert await ui.wait()==0
    resumed=await call('task.get',task_id=task['id']);assert resumed['state']=='running' and resumed['run_id']==console_run
    observed=await call('task.action',task_id=task['id'],tool='android_snapshot',arguments={})
    raw=await call('evidence.artifact',event_ref=observed['artifacts'][0]);tree=ET.fromstring(raw['text'])
    assert json.loads(node(tree,'Catalog result').get('text'))==expected_result
    png=await call('evidence.artifact',event_ref=observed['images'][0]);(ROOT/'outputs/android-remote-console-native.png').write_bytes(base64.b64decode(png['data']))
    assert (await call('task.complete',task_id=task['id'],outcome_evidence=observed['evidence_ref']))['state']=='completed'
    checks['real_cua_console_input_submit_and_same_session_continue']=True
    journal=[json.loads(line) for line in (s.root/'evidence/events.jsonl').read_text().splitlines()]
    targeted=[e for e in journal if e.get('target_id')==fixture['serial']]
    assert targeted and all(e['target_type']=='android-remote' for e in targeted)
    checks['remote_target_provenance']=True
    report['status']='passed'
   finally:
    if s:await s.stop();s.log.close()
  assert fixture['owner_cleanup_verified'] and fixture['test_copy_removed'];checks['fixture_cleanup']=True
  # Keep the browser regression outside the emulator lifetime on this 8 GiB host.
  browser=RemoteService(ROOT/'work'/('remote-go-browser-'+__import__('uuid').uuid4().hex[:10]),fixture['remote_config'],binary=BINARY);await browser.start()
  try:
   regression_env=dict(os.environ,WORKFLOW_TOKEN=browser.token,WORKFLOW_URL=browser.url)
   regression=await asyncio.create_subprocess_exec(str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/android-remote-go-browser-regression.json'),env=regression_env)
   assert await regression.wait()==0;checks['browser_go_regression']=True
  finally:await browser.stop();browser.log.close()
  assert all(checks.values())
 except BaseException as e:report['status']='failed';report['failure_type']=type(e).__name__;raise
 finally:
  if fixture:report['fixture']={k:v for k,v in fixture.items() if k in ['physical_usb_verified','host_queries','device_connections','owner_cleanup_verified','test_copy_removed','owner_anr_waits']}
  report['main_files_preserved']=all(hashlib.sha256((ROOT/f).read_bytes()).digest()==h for f,h in baseline.items())
  if not report['main_files_preserved']:report['status']='failed'
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat()
  (ROOT/'outputs/android-remote-go-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed'
 print(json.dumps({'status':report['status'],'checks':len(checks)}))
if __name__=='__main__':asyncio.run(main())
