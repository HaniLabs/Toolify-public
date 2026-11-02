#!/usr/bin/env python3
"""Exercise protected JSON observations with a real Cua capture and owned provider.

The provider and service are isolated loopback processes; no public weather claim is made.
"""
import argparse
import copy
import json
import os
import pathlib
import socket
import subprocess
import time
import uuid
from urllib.parse import urlencode
from client import call, ROOT


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', type=pathlib.Path, default=ROOT/'work/workflow-json-outcomes')
    parser.add_argument('--output', type=pathlib.Path, default=ROOT/'outputs/json-outcome-verification.json')
    args = parser.parse_args()
    state = ROOT/'work'/('json-outcomes-'+uuid.uuid4().hex[:10])
    state.mkdir(mode=0o700)
    provider_port, service_port = free_port(), free_port()
    origin = f'http://127.0.0.1:{provider_port}'
    endpoint = origin+'/lookup'
    rule = {'id':'fixture.lookup','url':endpoint,'method':'GET','network':'loopback','read_only':True,'auth':False,
            'query':{'name':{'required':True,'max_bytes':32,'pattern':'^[A-Za-z]{2,32}$'},'format':{'required':True,'max_bytes':4,'pattern':'^json$'}},
            'max_calls':1,'max_response_bytes':16384}
    policy = {'endpoint':endpoint,'operation':'fixture.lookup','fixed_query':{'format':'json'},'input_query':{'name':'city'},
              'projection':{'fields':{'name':{'path':['name']},'temperature':{'path':['weather','temperature']}}}}
    saved = {key:os.environ.get(key) for key in ('WORKFLOW_URL','WORKFLOW_TOKEN')}
    os.environ['WORKFLOW_URL'] = f'http://127.0.0.1:{service_port}'
    log = (state/'service.log').open('w')
    provider = service = active = None
    owner = None
    report = {'status':'incomplete','controlled_fixture':True,'state_directory':str(state),
              'scope':'owned loopback JSON provider; protected real Cua snapshots; projected output and input-bound query'}
    def capture():
        return call('capture.start', account_id='fixture')['run_id']
    def observe(city, query=None):
        url = endpoint+'?'+(query if query is not None else urlencode({'name':city,'format':'json'}))
        call('capture.action',account_id='fixture',run_id=active,tool='browser_navigate',arguments={'url':url})
        snap = call('capture.action',account_id='fixture',run_id=active,tool='get_browser_state',arguments={'snapshot_format':'semantic_v2','include_screenshot':True})
        data = snap['result']
        matches = []
        for node in data['content_refs']:
            if node.get('frame')=='main' and node.get('visibility')=='in_viewport' and isinstance(node.get('name'),str):
                try:
                    value = json.loads(node['name'])
                    if isinstance(value,dict) and 'weather' in value: matches.append(value)
                except ValueError: pass
        assert len(matches)==1, data
        value = matches[0]
        return {'input':{'city':city},'expected':{'name':value['name'],'temperature':value['weather']['temperature']},'outcome_evidence':snap['evidence_ref']}, value['generationtime_ms']
    def stop():
        call('capture.stop',account_id='fixture',run_id=active)
        record = call('capture.get',account_id='fixture',run_id=active)
        assert record['state']=='completed' and not record.get('cleanup_error'), record
        return record
    def refused(cases):
        try: call('workflow.validate',account_id='fixture',version_id=version['id'],cases=cases)
        except RuntimeError as exc:
            assert 'expected JSON does not match a fresh protected input-bound browser observation' in str(exc), str(exc)
            return True
        raise AssertionError('invalid cases were accepted')
    def wait(job):
        deadline=time.monotonic()+40
        while time.monotonic()<deadline:
            job=call('job.get',account_id='fixture',job_id=job['id'])
            if job['state'] not in ('queued','running'): return job
            time.sleep(.1)
        raise AssertionError('job timeout')
    try:
        provider = subprocess.Popen(['python3',str(ROOT/'examples/jsonprojection/server.py'),'--port',str(provider_port)],stdout=log,stderr=log)
        service = subprocess.Popen([str(args.binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{service_port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
        for _ in range(100):
            try:
                os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip()
                call('capabilities')
                break
            except Exception:
                if service.poll() is not None or provider.poll() is not None: raise RuntimeError('fixture process exited')
                time.sleep(.1)
        else: raise RuntimeError('service startup timed out')
        owner=os.environ['WORKFLOW_TOKEN']
        call('environment.put',id='fixture-json',kind='browser',origins=[origin],http_rules=[rule],json_outcome=policy)
        call('account.put',id='fixture',environment_id='fixture-json')
        print('Capturing discovery and building fixture workflow',flush=True)
        active=capture(); discovery=active
        discovered,_=observe('Boston')
        stop(); active=None
        version=call('workflow.create',account_id='fixture',name='json-projection-fixture',description='Look up fixture temperature',mode='http',transport='broker',operations=['fixture.lookup'],read_only=True,requires_auth=False,timeout_seconds=25,allowed_origins=[origin],evidence=[discovered['outcome_evidence']],source=(ROOT/'examples/jsonprojection/workflow.go').read_text())
        version=call('workflow.build',account_id='fixture',version_id=version['id'])
        print('Capturing fresh cases and testing protected evidence checks',flush=True)
        active=capture(); assert active != discovery
        boston,gen1=observe('Boston')
        london,gen2=observe('London')
        duplicate,_=observe('Duplicate')
        wrong_query,_=observe('Boston','name=Boston&name=London&format=json')
        extra_query,_=observe('Boston','name=Boston&format=json&extra=1')
        assert gen1 != gen2
        cases=[boston,london]
        report['active_capture_refused']=refused(cases)
        report['validation_capture']=stop(); active=None
        altered=copy.deepcopy(cases); altered[0]['expected']['temperature'] += 1
        report['forged_expected_refused']=refused(altered)
        mismatched=copy.deepcopy(cases); mismatched[0]['input']={'city':'London'}
        report['wrong_input_refused']=refused(mismatched)
        report['duplicate_json_key_refused']=refused([duplicate,london])
        report['duplicate_query_refused']=refused([wrong_query,london])
        report['extra_query_refused']=refused([extra_query,london])
        version=call('workflow.validate',account_id='fixture',version_id=version['id'],cases=cases)
        assert version['validated'],version
        report.update(version=version,validation_cases=cases,generationtime_examples=[gen1,gen2])
        print('Running validated workflow and checking a new protected observation',flush=True)
        job=wait(call('workflow.run',account_id='fixture',version_id=version['id'],input={'city':'Paris'}))
        assert job['state']=='completed',job
        assert job['result']['broker']['calls']=={'fixture.lookup':1},job
        active=capture(); routine,gen3=observe('Paris'); stop(); active=None
        assert job['result']['output']==routine['expected'],job
        assert gen3 not in (gen1,gen2)
        report.update(execution=job,routine_observation=routine,changed_excluded_generationtime=True,status='passed')
    finally:
        if owner: os.environ['WORKFLOW_TOKEN']=owner
        if active:
            try: call('capture.stop',account_id='fixture',run_id=active)
            except Exception: pass
        for process in (service,provider):
            if process and process.poll() is None:
                process.terminate()
                try: process.wait(timeout=45)
                except subprocess.TimeoutExpired: process.kill(); process.wait()
        log.close()
        for key,value in saved.items():
            if value is None: os.environ.pop(key,None)
            else: os.environ[key]=value
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'status':report['status'],'report':str(args.output)}),flush=True)

if __name__=='__main__': main()
