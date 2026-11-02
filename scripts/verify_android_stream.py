#!/usr/bin/env python3
"""Real opt-in Android log collector verification with Cua-owned UI and device."""
from client import next_evidence_after
import asyncio
import hashlib
import json
import os
import socket
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
from client import call, ROOT

async def stop_fixture_app(binding):
    from cua_sandbox.transport.adb import ADBTransport
    os.environ.update(ADB_SERVER_SOCKET='tcp:5039',ANDROID_ADB_SERVER_PORT='5039')
    transport=ADBTransport(serial=binding['serial'],sdk_root=str(ROOT/'work/android/sdk'))
    await transport.connect()
    try:
        boot=await transport.send('shell',command='cat /proc/sys/kernel/random/boot_id')
        assert boot['stdout'].strip()==binding['boot_id']
        result=await transport.send('shell',command='am force-stop com.android.settings')
        assert result['returncode']==0
    finally:await transport.disconnect()

def main():
    state=ROOT/'work'/('android-stream-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    log=(state/'service.log').open('w')
    process=subprocess.Popen([str(ROOT/'work/workflow-android-stream'),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--android-python',str(ROOT/'work/android/venv/bin/python'),'--android-bridge',str(ROOT/'integrations/android/bridge.py')],stdout=log,stderr=log)
    saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN','ADB_SERVER_SOCKET','ANDROID_ADB_SERVER_PORT']}
    active=None;report={'state_directory':str(state),'scope':'owned local emulator; actual Settings main-process logcat stream'}
    try:
        os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
        for _ in range(100):
            try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');break
            except Exception:time.sleep(.1)
        else:raise RuntimeError('Service unavailable')
        call('environment.put',id='device',kind='android-emulator',android_package='com.android.settings',android_logcat_stream=True)
        call('account.put',id='native',environment_id='device')
        print('Starting Cua Android capture with live log collector',flush=True)
        start=call('capture.start',account_id='native');active=start['run_id'];report['run_id']=active
        def action(tool,**args):return call('capture.action',account_id='native',run_id=active,tool=tool,arguments=args)
        def rows(kind):
            result=[];after=0
            for _ in range(32):
                response=call('evidence.search',account_id='native',run_id=active,kind=kind,after=after,limit=200)
                page=response['events'];result.extend(page)
                next_after=next_evidence_after(response,after)
                if next_after is None:return result
                after=next_after
            raise AssertionError('Evidence page budget exceeded')
        def wait_rows(kind,predicate):
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                result=rows(kind)
                if predicate(result):return result
                time.sleep(.3)
            raise AssertionError('Required stream observation unavailable: '+kind)
        def snapshot():
            for _ in range(5):
                try:
                    snap=action('android_snapshot')
                    raw=call('evidence.artifact',account_id='native',event_ref=snap['artifacts'][0])
                    xml=ET.fromstring(raw['text'])
                    if snap['result']['interaction_available']:return snap,xml
                except RuntimeError as e:
                    if 'Fresh native UI unavailable' not in str(e):raise
                time.sleep(2)
            raise AssertionError('Settings UI unavailable')
        def interact():
            action('android_launch');snap,xml=snapshot()
            nodes=[n for n in xml.iter('node') if n.get('text')=='Battery' and n.get('workflow-ref')]
            assert len(nodes)==1
            action('android_tap',snapshot_id=snap['result']['snapshot_id'],ref=nodes[0].get('workflow-ref'))
            snap,xml=snapshot();assert any(n.get('text')=='Battery usage' for n in xml.iter('node'))
            return snap
        interact()
        bound=wait_rows('android.stream.process.bound',lambda r:len(r)>0)
        first=bound[0]['process_id'];wait_rows('android.stream.log',lambda r:any(e['process_id']==first for e in r))
        print('Live Settings logs observed; restarting only the owned test app',flush=True)
        asyncio.run(stop_fixture_app(start['binding']))
        wait_rows('android.stream.process.unbound',lambda r:any(e['process_id']==first for e in r))
        final_snapshot=interact()
        bound=wait_rows('android.stream.process.bound',lambda r:len({e['process_id'] for e in r})>=2)
        second=bound[-1]['process_id']
        events=wait_rows('android.stream.log',lambda r:any(e['process_id']==second for e in r))
        sample=next(e for e in events if e['process_id']==second)
        artifact=call('evidence.artifact',account_id='native',event_ref=active+'/'+sample['id'])
        assert artifact['text'] and hashlib.sha256(artifact['text'].encode()).hexdigest()==sample['data']['sha256']
        assert sample['data']['pid_namespace']=='Android device' and sample['session_id']==start['binding']['boot_id'] and sample['thread_id']>0
        assert artifact['text'] not in json.dumps(events)
        report.update(process_bindings=bound,observed_log_records=len(events),sample_event=sample,raw_artifact_verified=True,final_ui_snapshot=final_snapshot['evidence_ref'])
        call('capture.stop',account_id='native',run_id=active)
        record=call('capture.get',account_id='native',run_id=active)
        assert record['state']=='completed' and not record.get('cleanup_error'),record
        assert record['coverage']['modules']['android-logcat']=='streamed'
        report['capture']=record
        report['final_log_records']=len(rows('android.stream.log'))
        export=subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'integrations/bench_export.py'),'--account','native','--run',active,'--url',os.environ['WORKFLOW_URL'],'--token-file',str(state/'owner.token'),'--include-images','--output',str(state/'bench-export')],capture_output=True,text=True,check=True,timeout=90)
        report['bench']=json.loads(export.stdout)
        assert report['bench']['rows']>report['final_log_records'] and report['bench']['image_pixels_roundtrip_verified']
        active=None;report['status']='passed' 
    finally:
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
        (ROOT/'outputs/android-stream-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'status':report['status'],'report':'outputs/android-stream-checks.json'}),flush=True)

if __name__=='__main__':main()
