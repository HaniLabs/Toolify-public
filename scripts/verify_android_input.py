#!/usr/bin/env python3
"""Real Cua native input on a disposable APK/emulator; physical USB unverified."""
import asyncio,base64,datetime,json,pathlib,subprocess,xml.etree.ElementTree as ET
from android_usb_fixture import ROOT,usb_fixture
from verify_android_usb import Service
PACKAGE='org.workflow.inputfixture'

def tree(result):return ET.fromstring(base64.b64decode(result['artifacts'][0]['data']))
def node(xml,**attributes):
 found=[n for n in xml.iter('node') if all(n.get(k)==v for k,v in attributes.items()) and n.get('workflow-ref')]
 assert len(found)==1,(attributes,len(found));return found[0].get('workflow-ref')

async def main():
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','physical_usb_verified':False,'checks':{}};checks=report['checks'];fixture=None;s=None
 try:
  print('Starting isolated native input fixture',flush=True)
  async with usb_fixture(PACKAGE,ROOT/'work/android/input-fixture/input-fixture.apk') as fixture:
   try:
    # First exercise the original owned Cua transport, without the USB fixture proxy.
    owner=fixture['owner_call'];view=await owner('android_snapshot');xml=tree(view)
    ref=node(xml,**{'class':'android.widget.EditText','focused':'true'})
    await owner('android_type',{'snapshot_id':view['snapshot_id'],'ref':ref,'text':'owned-path'})
    view=await owner('android_snapshot');assert any(n.get('text')=='owned-path' for n in tree(view).iter('node'))
    checks['owned_transport_actual_text']=True
    ref=node(tree(view),text='CLEAR INPUT');await owner('android_tap',{'snapshot_id':view['snapshot_id'],'ref':ref})
    # The private product service uses the production USB adapter through test metadata.
    s=Service(fixture['state']/'product',fixture['address']);await s.start()
    await s.call('environment.put',id='input',kind='android-usb',android_package=PACKAGE,android_usb_serial=fixture['serial'],android_shared_device_assurance=True)
    await s.call('account.put',id='device',environment_id='input',principals=['reader'],grants={'reader':['account.get','capture.get','evidence.search']})
    async def call(op,**args):return await s.call(op,account_id='device',**args)
    task=await call('task.create',description='Enter literal text and scroll the controlled Android fixture.',expected={'android_ui':{'package':PACKAGE,'nodes':[{'text':'Row 30'}]}},max_actions=80)
    task=await call('task.start',task_id=task['id']);run=task['run_id']
    async def action(tool,**args):return await call('task.action',task_id=task['id'],tool=tool,arguments=args)
    async def snap():
     value=await action('android_snapshot');raw=await call('evidence.artifact',event_ref=value['artifacts'][0]);xml=ET.fromstring(raw['text']);assert value['result']['interaction_available'];return value,xml
    print('Checking literal input, protected evidence, keys and scrolling',flush=True)
    value,xml=await snap();ref=node(xml,**{'class':'android.widget.EditText','focused':'true'})
    await action('android_tap',snapshot_id=value['result']['snapshot_id'],ref=ref)
    value,xml=await snap();ref=node(xml,**{'class':'android.widget.EditText','focused':'true'})
    png=await call('evidence.artifact',event_ref=value['images'][0]);(ROOT/'outputs/android-input-focused.png').write_bytes(base64.b64decode(png['data']))
    report['observed_keyboard_package']=value['result'].get('excluded_keyboard_package')
    text="O'Reilly $(printf BAD); %s 50%"
    typed=await action('android_type',snapshot_id=value['result']['snapshot_id'],ref=ref,text=text)
    await s.reject('task.action',account_id='device',task_id=task['id'],tool='android_type',arguments={'snapshot_id':value['result']['snapshot_id'],'ref':ref,'text':'stale'})
    value,xml=await snap();assert any(n.get('text')==text for n in xml.iter('node'))
    journal=[json.loads(line) for line in (s.root/'evidence/events.jsonl').read_text().splitlines()]
    inputs=[e for e in journal if e['kind']=='android.input'];assert len(inputs)==1
    input_ref=run+'/'+inputs[0]['id']
    await s.reject('evidence.artifact',token=s.reader,account_id='device',event_ref=input_ref)
    raw=await call('evidence.artifact',event_ref=input_ref);protected=json.loads(raw['text']);assert protected['arguments']['text']==text
    assert len(protected['nonce'])==32 and protected['nonce'] not in (s.root/'evidence/events.jsonl').read_text()
    assert text not in (s.root/'evidence/events.jsonl').read_text()
    checks['literal_text_and_protected_input']=True;checks['stale_snapshot_refused']=True
    ref=node(xml,**{'class':'android.widget.EditText','focused':'true'})
    await action('android_key',snapshot_id=value['result']['snapshot_id'],ref=ref,key='backspace')
    value,xml=await snap();assert any(n.get('text')==text[:-1] for n in xml.iter('node'))
    ref=node(xml,**{'class':'android.widget.EditText','focused':'true'})
    await action('android_key',snapshot_id=value['result']['snapshot_id'],ref=ref,key='enter')
    value,xml=await snap();assert any(n.get('text')=='Value: '+text[:-1] for n in xml.iter('node'));checks['native_key_outcomes']=True
    report['downward_swipes']=0
    for attempt in range(24):
     if any(n.get('text')=='Row 30' and n.get('workflow-ref') for n in xml.iter('node')):break
     ref=node(xml,scrollable='true')
     await action('android_scroll',snapshot_id=value['result']['snapshot_id'],ref=ref,direction='down')
     report['downward_swipes']+=1
     value,xml=await snap()
     print('Observed scroll '+str(attempt+1)+': '+', '.join(n.get('text') for n in xml.iter('node') if n.get('text','').startswith('Row ')),flush=True)
    assert any(n.get('text')=='Row 30' and n.get('workflow-ref') for n in xml.iter('node')), 'Final row not reached by observed scrolling'
    completed=await call('task.complete',task_id=task['id'],outcome_evidence=value['evidence_ref']);assert completed['state']=='completed'
    checks['scroll_and_protected_task_outcome']=True
    # Clear only this test fixture via its separately retained owner before UI task.
    view=await owner('android_snapshot');ref=node(tree(view),text='CLEAR INPUT')
    await owner('android_tap',{'snapshot_id':view['snapshot_id'],'ref':ref})
    task=await call('task.create',description='Enter console-text in the controlled Android fixture.',expected={'android_ui':{'package':PACKAGE,'nodes':[{'text':'Value: console-text'}]}},max_actions=40)
    task=await call('task.start',task_id=task['id']);run=task['run_id']
    await call('task.takeover',task_id=task['id'],reason='Verify owner text controls in the console.')
    (ROOT/'work/android-input-ui-ready.json').write_text(json.dumps({'url':s.url,'state_directory':str(s.root)}))
    print('Exercising owner console through real Cua browser',flush=True)
    process=await asyncio.create_subprocess_exec(str(ROOT/'work/verify-android-input-console'))
    assert await process.wait()==0
    resumed=await call('task.get',task_id=task['id']);assert resumed['state']=='running'
    value,xml=await snap();assert any(n.get('text')=='Value: console-text' for n in xml.iter('node'))
    png=await call('evidence.artifact',event_ref=value['images'][0]);(ROOT/'outputs/android-input-native-outcome.png').write_bytes(base64.b64decode(png['data']))
    completed=await call('task.complete',task_id=task['id'],outcome_evidence=value['evidence_ref']);assert completed['state']=='completed'
    checks['real_cua_console_type_enter_continue']=True
    await fixture['owner_read']();checks['external_device_retained']=True
    report['status']='passed'
   finally:
    if s:await s.stop();s.log.close()
  assert fixture['owner_cleanup_verified'] and fixture['test_copy_removed'];checks['owned_fixture_cleanup']=True
 except BaseException as error:
  report['status']='failed';report['failure_type']=type(error).__name__;raise
 finally:
  if fixture:report['fixture']={k:str(v) if isinstance(v,pathlib.Path) else v for k,v in fixture.items() if not callable(v)}
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat()
  (ROOT/'outputs/android-input-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'checks':len(checks),'physical_usb_verified':False}))
if __name__=='__main__':asyncio.run(main())
