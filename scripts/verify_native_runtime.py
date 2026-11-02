#!/usr/bin/env python3
"""Real Android discovery and internal application-API runtime verification.
This does not promote a workflow through the product service API.
"""
import asyncio
import re
import json
import os
import socket
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
from client import call, ROOT


async def fixture_level(binding, level):
    """Out-of-band fixture setup through Cua; never a saved workflow capability."""
    from cua_sandbox.transport.adb import ADBTransport
    assert binding['serial']=='emulator-5554'
    command=subprocess.check_output(['/bin/ps','-ww','-p',str(binding['emulator_pid']),'-o','command='],text=True)
    assert str(ROOT/'work/android/sdk/emulator') in command
    saved={k:os.environ.get(k) for k in ['ADB_SERVER_SOCKET','ANDROID_ADB_SERVER_PORT']}
    os.environ['ADB_SERVER_SOCKET']='tcp:5039';os.environ['ANDROID_ADB_SERVER_PORT']='5039'
    transport=ADBTransport(serial=binding['serial'],sdk_root=str(ROOT/'work/android/sdk'))
    try:
        await transport.connect()
        boot=await transport.send('shell',command='cat /proc/sys/kernel/random/boot_id')
        assert boot['returncode']==0 and boot['stdout'].strip()==binding['boot_id']
        assert level in [None,73,41]
        result=await transport.send('shell',command='dumpsys battery reset' if level is None else 'dumpsys battery set level '+str(level))
        assert result['returncode']==0
    finally:
        await transport.disconnect()
        for k,v in saved.items():
            if v is None:os.environ.pop(k,None)
            else:os.environ[k]=v


def percent_labels(labels):
    return [int(m[1]) for x in labels if (m:=re.fullmatch(r'\s*(\d+)\s*%\s*',x))]


def main():
    state=ROOT/'work'/('native-runtime-'+uuid.uuid4().hex[:10]);state.mkdir()
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    log=(state/'service.log').open('w')
    process=subprocess.Popen([str(ROOT/'work/workflow-native'),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--android-python',str(ROOT/'work/android/venv/bin/python'),'--android-bridge',str(ROOT/'integrations/android/bridge.py')],stdout=log,stderr=log)
    saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};active=None;binding=None;simulated=False
    report={'state_directory':str(state),'scope':'internal application API runtime; product job integration pending'}
    try:
        os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
        for _ in range(100):
            try:
                os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');break
            except Exception:time.sleep(.1)
        else:raise RuntimeError('Private service unavailable')
        call('environment.put',id='device',kind='android-emulator',android_package='com.android.settings')
        call('account.put',id='native',environment_id='device')
        def action(tool,**args):return call('capture.action',account_id='native',run_id=active,tool=tool,arguments=args)
        def snapshot(label):
            for attempt in range(5):
                try:r=action('android_snapshot')
                except RuntimeError as error:
                    if 'Fresh native UI unavailable' not in str(error) or attempt==4:raise
                    time.sleep(2);continue
                raw=call('evidence.artifact',account_id='native',event_ref=r['artifacts'][0]);xml=ET.fromstring(raw['text'])
                if r['result']['interaction_available'] and any(n.get('text')==label for n in xml.iter('node')):return r,xml
                time.sleep(2)
            raise AssertionError('Native screen unavailable: '+label)
        def battery_view():
            action('android_launch');snap,xml=snapshot('Battery')
            nodes=[n for n in xml.iter('node') if n.get('text')=='Battery' and n.get('workflow-ref')];assert len(nodes)==1
            action('android_tap',snapshot_id=snap['result']['snapshot_id'],ref=nodes[0].get('workflow-ref'))
            return snapshot('Battery usage')
        def start():
            nonlocal active,binding
            started=call('capture.start',account_id='native');active=started['run_id'];binding=started['binding']
        def stop():
            nonlocal active
            call('capture.stop',account_id='native',run_id=active);record=call('capture.get',account_id='native',run_id=active)
            assert record['state']=='completed' and not record.get('cleanup_error');active=None
        print('Booting native API discovery',flush=True);start()
        snap,xml=battery_view();read=action('android_battery')
        raw=call('evidence.artifact',account_id='native',event_ref=read['artifacts'][0]);reading=json.loads(raw['text'])
        labels=[n.get('text') for n in xml.iter('node') if n.get('text')]
        assert percent_labels(labels)==[reading['level']] and reading['scale']==100
        ready={'url':os.environ['WORKFLOW_URL'],'state_directory':str(state),'discovery_evidence':read['evidence_ref'],'discovery_run':active,'discovery_values':{k:reading[k] for k in ['level','scale','status']},'discovery_labels':labels}
        (ROOT/'work/native-runtime-ready.json').write_text(json.dumps(ready,indent=2))
        print(json.dumps({'discovered':ready['discovery_values'],'ui_labels':labels}),flush=True)
        stop()
        example=ROOT/'examples/androidbattery/workflow.go'
        deadline=time.monotonic()+900
        while not example.exists() and time.monotonic()<deadline:time.sleep(1)
        assert example.exists(),'Agent-authored source unavailable'
        print('Booting independent native outcome session',flush=True);start();snap,xml=battery_view()
        assert active!=ready['discovery_run']
        runner=ROOT/'work/verify-native-runner'
        deadline=time.monotonic()+900
        while not runner.exists() and time.monotonic()<deadline:time.sleep(1)
        assert runner.exists(),'Native runtime verifier unavailable'
        ready.update(run_id=active)
        for level,field in [(73,'percent'),(41,'full')]:
            simulated=True;asyncio.run(fixture_level(binding,level));time.sleep(1)
            snap,xml=battery_view()
            labels=[n.get('text') for n in xml.iter('node') if n.get('text')]
            assert percent_labels(labels)==[level], 'UI did not reflect fixture state'
            expected=level if field=='percent' else level==100
            ready['cases']=[{'input':{'field':field},'expected':{'value':expected},'outcome_evidence':snap['evidence_ref']}]
            (ROOT/'work/native-runtime-ready.json').write_text(json.dumps(ready,indent=2))
            subprocess.run([str(runner)],cwd=ROOT,check=True,timeout=120)
            execution=json.loads((ROOT/'outputs/native-runtime-execution.json').read_text())
            ready['version_id']=execution['version_id']
        assert execution['routine_execution']['output']=={'value':41}
        report['runtime']=execution
        report['fixture_levels']=[73,41]
        asyncio.run(fixture_level(binding,None));simulated=False
        stop();report['status']='passed'
    finally:
        if simulated and binding:
            try:asyncio.run(fixture_level(binding,None))
            except Exception:report["fixture_reset_unverified"]=True
        if active:
            try:call('capture.stop',account_id='native',run_id=active)
            except Exception:pass
        process.terminate()
        try:process.wait(timeout=60)
        except subprocess.TimeoutExpired:process.kill();process.wait();report['forced_shutdown']=True
        log.close()
        for k,v in saved.items():
            if v is None:os.environ.pop(k,None)
            else:os.environ[k]=v
        (ROOT/'outputs/native-runtime-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'status':report['status'],'report':'outputs/native-runtime-checks.json'}),flush=True)

if __name__=='__main__':main()
