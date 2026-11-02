#!/usr/bin/env python3
"""Real product native workflow admission, UI promotion, jobs and revocation.
"""
import datetime
import secrets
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
    state=ROOT/'work'/('native-product-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700);agent_token=secrets.token_hex(32);(state/'principals.json').write_text(json.dumps({agent_token:'native-agent'}));os.chmod(state/'principals.json',0o600)
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    log=(state/'service.log').open('w')
    process=subprocess.Popen([str(ROOT/'work/workflow-native-product'),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--android-python',str(ROOT/'work/android/venv/bin/python'),'--android-bridge',str(ROOT/'integrations/android/bridge.py')],stdout=log,stderr=log)
    saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};active=None;binding=None;simulated=False
    report={'state_directory':str(state),'scope':'product application API mode, independent native UI promotion, owned jobs and scheduled revocation'}
    try:
        os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
        for _ in range(100):
            try:
                os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');break
            except Exception:time.sleep(.1)
        else:raise RuntimeError('Private service unavailable')
        call('environment.put',id='device',kind='android-emulator',android_package='com.android.settings',native_operations=['android.battery.read'])
        grants={'native-agent':['workflow.create','workflow.build','workflow.get','workflow.validate','workflow.run','job.get','schedule.create','schedule.get','evidence.artifact']}
        call('account.put',id='native',environment_id='device',principals=['native-agent'],grants=grants)
        owner_token=os.environ['WORKFLOW_TOKEN']
        def agent(operation,**args):
            os.environ['WORKFLOW_TOKEN']=agent_token
            try:return call(operation,**args)
            finally:os.environ['WORKFLOW_TOKEN']=owner_token
        def refused(fn,fragment):
            try:fn()
            except RuntimeError as error:
                assert fragment in str(error),str(error);return True
            raise AssertionError('Expected refusal: '+fragment)
        def wait_job(job):
            deadline=time.monotonic()+420
            while time.monotonic()<deadline:
                job=call('job.get',account_id='native',job_id=job['id'])
                if job['state'] not in ['queued','running']:return job
                time.sleep(.3)
            raise RuntimeError('Native job did not settle')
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
        discovery=active;discovery_ref=read['evidence_ref'];report['discovery_run']=active
        stop()
        spec=dict(account_id='native',name='battery',mode='application-api',transport='native',read_only=True,timeout_seconds=15,allowed_origins=[],operations=['android.battery.read'],evidence=[discovery_ref],source=(ROOT/'examples/androidbattery/workflow.go').read_text())
        report['missing_grant_rejected']=refused(lambda:agent('workflow.create',**spec),'not granted')
        call('account.access',account_id='native',principals=['native-agent'],grants=grants,native_operations={'native-agent':['android.battery.read']})
        version=agent('workflow.create',**spec);version=agent('workflow.build',account_id='native',version_id=version['id'])
        report['unvalidated_run_rejected']=refused(lambda:agent('workflow.run',account_id='native',version_id=version['id'],input={'field':'percent'}),'built and validated')
        print('Booting independent product validation session',flush=True);start();snap,xml=battery_view()
        assert active!=discovery
        report['validation_run']=active;report['validations']=[]
        for level in [73,41]:
            simulated=True;asyncio.run(fixture_level(binding,level));time.sleep(1)
            snap,xml=battery_view()
            assert percent_labels([n.get('text') for n in xml.iter('node') if n.get('text')])==[level]
            cases=[{'input':{'field':field},'expected':{'value':level if field=='percent' else level==100},'outcome_evidence':snap['evidence_ref'],'native_outcome':'android.battery.'+field} for field in ['percent','full']]
            if level==73:
                bad=[dict(c,expected={'value':999}) for c in cases]
                report['forged_ui_outcome_rejected']=refused(lambda:agent('workflow.validate',account_id='native',version_id=version['id'],cases=bad),'current protected native UI')
            version=agent('workflow.validate',account_id='native',version_id=version['id'],cases=cases)
            assert version['validated'] and all(c['match'] and len(c['native_evidence'])==3 for c in version['validation'])
            report['validations'].append(version['validation'])
            print('Product native promotion matched UI at '+str(level)+'%',flush=True)
        report['version_id']=version['id']
        asyncio.run(fixture_level(binding,None));simulated=False
        stop()
        print('Running promoted product job in its own emulator session',flush=True)
        job=wait_job(agent('workflow.run',account_id='native',version_id=version['id'],input={'field':'percent'}))
        assert job['state']=='completed',job
        assert job['result']['output']=={'value':100},job
        record=call('capture.get',account_id='native',run_id=job['capture_run_id'])
        assert record['state']=='completed' and not record.get('cleanup_error') and job['capture_run_id']!=report['validation_run']
        report['routine_job']=job;report['routine_capture']=record
        next_time=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=2)).isoformat()
        schedule=agent('schedule.create',account_id='native',version_id=version['id'],input={'field':'full'},next=next_time,interval_seconds=60)
        print('Checking scheduled dispatch and revocation during native startup',flush=True)
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            schedule=agent('schedule.get',account_id='native',schedule_id=schedule['id'])
            if schedule.get('last_job'):
                scheduled=call('job.get',account_id='native',job_id=schedule['last_job'])
                if scheduled.get('capture_run_id'):break
            time.sleep(.2)
        else:raise AssertionError('Native schedule did not start a runtime')
        call('account.revoke',account_id='native',principal='native-agent')
        scheduled=call('job.get',account_id='native',job_id=scheduled['id'])
        schedule=call('schedule.get',account_id='native',schedule_id=schedule['id'])
        stopped=call('capture.get',account_id='native',run_id=scheduled['capture_run_id'])
        assert scheduled['state']=='canceled' and not schedule['enabled']
        assert stopped['state'] in ['failed','interrupted','completed'] and not stopped.get('cleanup_error'),stopped
        report['revoked_schedule']={'job':scheduled,'schedule':schedule,'capture':stopped}
        report['revoked_principal_rejected']=refused(lambda:agent('workflow.run',account_id='native',version_id=version['id'],input={'field':'percent'}),'access')
        report['status']='passed'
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
        (ROOT/'outputs/native-product-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'status':report['status'],'report':'outputs/native-product-checks.json'}),flush=True)

if __name__=='__main__':main()
