#!/usr/bin/env python3
"""Real account-scoped Android capture, protected artifacts and AVD isolation."""
import json
import os
from pathlib import Path
import socket
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET
from client import call, ROOT


def main():
    state=ROOT/'work'/('android-service-'+uuid.uuid4().hex[:10]);state.mkdir()
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    reader_token=uuid.uuid4().hex+uuid.uuid4().hex
    (state/'principals.json').write_text(json.dumps({reader_token:'reader'}))
    log=(state/'service.log').open('w')
    process=subprocess.Popen([str(ROOT/'work/workflow-android'),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}',
        '--go',str(ROOT/'work/tools/go/bin/go'),'--android-python',str(ROOT/'work/android/venv/bin/python'),
        '--android-bridge',str(ROOT/'integrations/android/bridge.py')],stdout=log,stderr=log)
    saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']}
    active={};report={'state_directory':str(state),'checks':{},'runs':[]}
    try:
        os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
        for _ in range(100):
            try:
                owner=(state/'owner.token').read_text().strip();os.environ['WORKFLOW_TOKEN']=owner
                call('capabilities');break
            except Exception:time.sleep(.1)
        else:raise RuntimeError('Private service unavailable')
        for account in ['a','b']:
            call('environment.put',id='device-'+account,kind='android-emulator',android_package='com.android.settings')
            call('account.put',id=account,environment_id='device-'+account,principals=['reader'])
        def denied(op,**args):
            try:call(op,**args)
            except RuntimeError:return
            raise AssertionError('Unexpected success: '+op)
        def start(account):
            print('Starting account '+account,flush=True)
            result=call('capture.start',account_id=account);active[account]=result['run_id'];report['runs'].append(result)
            return result['run_id']
        def action(account,tool,**arguments):
            return call('capture.action',account_id=account,run_id=active[account],tool=tool,arguments=arguments)
        def snapshot(account,expected):
            for attempt in range(5):
                try:
                    result=action(account,'android_snapshot')
                    raw=call('evidence.artifact',account_id=account,event_ref=result['artifacts'][0])
                    xml=ET.fromstring(raw['text'])
                    if any(n.get('text')==expected for n in xml.iter('node')):
                        return result,xml
                except RuntimeError:
                    if attempt==4:raise
                time.sleep(2)
            raise AssertionError('Expected native screen unavailable: '+expected)
        def tap(account,snapshot,xml,label):
            matches=[n for n in xml.iter('node') if n.get('text')==label and n.get('workflow-ref')]
            assert len(matches)==1,(label,len(matches))
            return action(account,'android_tap',snapshot_id=snapshot['result']['snapshot_id'],ref=matches[0].get('workflow-ref'))
        def battery(account):
            action(account,'android_launch')
            snap,xml=snapshot(account,'Battery');tap(account,snap,xml,'Battery')
            return snapshot(account,'Battery percentage')
        def checked(xml):
            switches=[n for n in xml.iter('node') if n.get('class')=='android.widget.Switch']
            assert len(switches)==1
            return switches[0].get('checked')=='true'
        def stop(account):
            run=active.pop(account);result=call('capture.stop',account_id=account,run_id=run)
            assert result['state']=='completed',result
            assert not call('capture.get',account_id=account,run_id=run).get('cleanup_error')
            return run
        start('a')
        denied('capture.start',account_id='a')
        denied('capture.start',account_id='b') # host lock; account A remains usable
        report['checks']['exclusive_environment_and_host']=True
        snap,xml=battery('a');assert not checked(xml)
        ui_ref=snap['artifacts'][0];image_ref=snap['images'][0]
        request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'evidence_artifact','arguments':{'account_id':'a','event_ref':image_ref}}}
        mcp=subprocess.run([str(ROOT/'work/workflow-android'),'mcp','--url',os.environ['WORKFLOW_URL']],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True,timeout=30)
        assert json.loads(mcp.stdout)['result']['content'][1]['type']=='image'
        cli=subprocess.run([str(ROOT/'work/workflow-android'),'call','--url',os.environ['WORKFLOW_URL'],'capture.get'],input=json.dumps({'account_id':'a','run_id':active['a']}),capture_output=True,text=True,check=True,timeout=30)
        assert json.loads(cli.stdout)['state']=='running'
        report['checks']['cli_and_mcp_image']=True
        denied('evidence.artifact',account_id='b',event_ref=ui_ref)
        os.environ['WORKFLOW_TOKEN']=reader_token
        denied('capture.action',account_id='a',run_id=active['a'],tool='android_back',arguments={})
        denied('evidence.artifact',account_id='a',event_ref=ui_ref)
        rows=call('evidence.search',account_id='a',run_id=active['a'],limit=200)['events']
        assert '<hierarchy' not in json.dumps(rows) and 'Battery percentage' not in json.dumps(rows)
        os.environ['WORKFLOW_TOKEN']=owner
        report['checks']['account_scope_and_artifact_grants']=True
        tap('a',snap,xml,'Battery percentage')
        denied('capture.action',account_id='a',run_id=active['a'],tool='android_tap',arguments={'snapshot_id':snap['result']['snapshot_id'],'ref':'n1'})
        snap,xml=snapshot('a','Battery percentage');assert checked(xml)
        report['checks']['fresh_ref_required']=True
        logs=action('a','android_logcat');assert logs['artifacts']
        raw=call('evidence.artifact',account_id='a',event_ref=logs['artifacts'][0]);assert raw['bytes']>0
        report['checks']['protected_logcat']=raw['bytes']
        run_a=stop('a')
        start('b');_,xml=battery('b');assert not checked(xml);stop('b')
        report['checks']['isolated_avd_state']=True
        start('a');snap,xml=battery('a');assert checked(xml)
        report['checks']['persistent_avd_state']=True
        # Restore the controlled test preference, then exercise account disconnect cleanup.
        tap('a',snap,xml,'Battery percentage')
        run=active.pop('a');call('account.disconnect',account_id='a')
        record=call('capture.get',account_id='a',run_id=run)
        assert record['state']=='interrupted' and not record.get('cleanup_error'),record
        denied('capture.start',account_id='a')
        report['checks']['disconnect_cleanup']=True
        call('account.reconnect',account_id='a')
        report['checks']['reconnect_without_replay']=call('account.get',account_id='a')['account']['state']=='active'
        report['status']='passed'
    finally:
        os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip()
        for account,run in active.items():
            try:call('capture.stop',account_id=account,run_id=run)
            except Exception:pass
        process.terminate()
        try:process.wait(timeout=60)
        except subprocess.TimeoutExpired:process.kill();process.wait();report['service_forced']=True
        log.close()
        for k,v in saved.items():
            if v is None:os.environ.pop(k,None)
            else:os.environ[k]=v
        (ROOT/'outputs/android-service-checks.json').write_text(json.dumps(report,indent=2))
    print(json.dumps(report),flush=True)

if __name__=='__main__':main()
