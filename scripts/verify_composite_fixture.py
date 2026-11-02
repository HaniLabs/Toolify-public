#!/usr/bin/env python3
"""Exercise composite browser JSON projection on an owned loopback provider.

Requires the candidate Toolify binary with composite-page support. Results
prove controlled local behavior only; they do not certify a public website.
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


def query_for(data):
    return {'fulfillmentOptionsInput': {
        'sku': data['sku'],
        'buttonState': {'context':'PDP','destinationZipCode':data['zip'], 'fulfillmentOption':'PICKUP','storeId':data['store']},
        'inStorePickup': {'storeId':data['store']},
        'shipping': {'destinationZipCode':data['zip']},
    }}


def policy_for(endpoint):
    data = query_for({'sku':'','zip':'','store':''})
    slots = [
        (['fulfillmentOptionsInput','sku'],'sku'),
        (['fulfillmentOptionsInput','buttonState','destinationZipCode'],'zip'),
        (['fulfillmentOptionsInput','shipping','destinationZipCode'],'zip'),
        (['fulfillmentOptionsInput','buttonState','storeId'],'store'),
        (['fulfillmentOptionsInput','inStorePickup','storeId'],'store'),
    ]
    base = ['data','fulfillmentOptions']
    pickup = base + ['ispuDetails','0']
    shipping = base + ['shippingDetails','0']
    fields = {
        'sku': pickup+['sku'], 'shipping_sku': shipping+['sku'],
        'zip': shipping+['destinationZipCode'], 'store': pickup+['store','storeId'],
        'condition': pickup+['ispuAvailability','0','condition'],
        'shipping_condition': shipping+['shippingAvailability','0','condition'],
        'store_name': pickup+['store','name'], 'store_zip': pickup+['store','zip'],
        'pickup_eligible': pickup+['ispuAvailability','0','pickupEligible'],
        'instore_inventory_available': pickup+['ispuAvailability','0','instoreInventoryAvailable'],
        'shipping_eligible': shipping+['shippingAvailability','0','shippingEligible'],
        'pickup_records':base+['ispuDetails'], 'shipping_records':base+['shippingDetails'],
        'pickup_availability':pickup+['ispuAvailability'], 'shipping_availability':shipping+['shippingAvailability'],
    }
    assertions = [
        {'field':'sku','input_field':'sku'}, {'field':'shipping_sku','input_field':'sku'},
        {'field':'zip','input_field':'zip'}, {'field':'store','input_field':'store'},
        {'field':'condition','constant':'NEW'}, {'field':'shipping_condition','constant':'NEW'},
        {'field':'pickup_records','array_length':1}, {'field':'shipping_records','array_length':1},
        {'field':'pickup_availability','array_length':1}, {'field':'shipping_availability','array_length':1},
    ]
    return {'read_only_assurance':True,'read_page':True,'pages':{},'controls':{},'max_calls':16,'max_text_bytes':4096,
            'composite_page': {'page':'result','query':{'endpoint':endpoint,'query_key':'variables','object':data,
                'fields':{'sku':{'min_digits':7,'max_digits':7},'zip':{'min_digits':5,'max_digits':5,'allow_leading_zero':True},
                          'store':{'min_digits':1,'max_digits':6}},
                'slots':[{'path':p,'field':f} for p,f in slots]},
                'projection':{'fields':{k:{'path':v} for k,v in fields.items()}},'assertions':assertions}}


def expected(data):
    available = data['sku'] != '2222222'
    pickup = {'condition':'NEW','pickupEligible':True,'instoreInventoryAvailable':available}
    shipping = {'condition':'NEW','shippingEligible':available}
    pickup_record = {'sku':data['sku'],'store':{'storeId':data['store'],'name':'Fixture Store','zip':'55113'},'ispuAvailability':[pickup]}
    shipping_record = {'sku':data['sku'],'destinationZipCode':data['zip'],'shippingAvailability':[shipping]}
    return {'sku':data['sku'],'shipping_sku':data['sku'],'zip':data['zip'],'store':data['store'],
            'condition':'NEW','shipping_condition':'NEW','pickup_eligible':True,
            'store_name':'Fixture Store','store_zip':'55113',
            'instore_inventory_available':available,'shipping_eligible':available,
            'pickup_records':[pickup_record],'shipping_records':[shipping_record],
            'pickup_availability':[pickup],'shipping_availability':[shipping]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=pathlib.Path, required=True)
    parser.add_argument('--output', type=pathlib.Path, default=ROOT/'outputs/composite-fixture-checks.json')
    args = parser.parse_args()
    state = ROOT/'work'/('composite-fixture-'+uuid.uuid4().hex[:10]); state.mkdir(mode=0o700)
    provider_port, service_port = free_port(), free_port()
    origin = f'http://127.0.0.1:{provider_port}'
    endpoint = origin+'/fulfillment'
    saved = {key:os.environ.get(key) for key in ('WORKFLOW_URL','WORKFLOW_TOKEN')}
    os.environ['WORKFLOW_URL'] = f'http://127.0.0.1:{service_port}'
    log = (state/'fixture.log').open('w')
    provider = service = None
    active = None
    report = {'status':'incomplete','scope':'controlled loopback provider and real Cua; no public stock certification','state_directory':str(state)}
    def capture(): return call('capture.start',account_id='fixture')['run_id']
    def navigate(data):
        # Go's encoding/json sorts map keys; the host additionally requires the
        # browser to be on that exact coordinator-constructed URL.
        variables = json.dumps(query_for(data),sort_keys=True,separators=(',',':'))
        url = endpoint+'?'+urlencode({'variables':variables})
        call('capture.action',account_id='fixture',run_id=active,tool='browser_navigate',arguments={'url':url})
    def navigate_and_observe(data):
        navigate(data)
        outcome = call('capture.action',account_id='fixture',run_id=active,tool='browser_json_snapshot',arguments={'input':data})
        assert outcome['result']==expected(data), outcome
        return {'input':data,'expected':outcome['result'],'outcome_evidence':outcome['evidence_ref']}
    def stop():
        call('capture.stop',account_id='fixture',run_id=active)
        current=call('capture.get',account_id='fixture',run_id=active)
        assert current['state']=='completed' and not current.get('cleanup_error'),current
        return current
    def refused(fn, fragment):
        try: fn()
        except RuntimeError as error:
            assert fragment in str(error), str(error)
            return True
        raise AssertionError('invalid protected outcome was accepted')
    def wait(job):
        for _ in range(600):
            job=call('job.get',account_id='fixture',job_id=job['id'])
            if job['state'] not in ('queued','running'): return job
            time.sleep(.2)
        raise RuntimeError('job timed out')
    try:
        provider=subprocess.Popen(['python3',str(ROOT/'examples/compositefixture/server.py'),'--port',str(provider_port)],stdout=log,stderr=log)
        service=subprocess.Popen([str(args.binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{service_port}',
            '--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
        for _ in range(200):
            try:
                os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip()
                call('capabilities'); break
            except Exception:
                if provider.poll() is not None or service.poll() is not None: raise RuntimeError('fixture process exited')
                time.sleep(.1)
        else: raise RuntimeError('fixture startup timed out')
        call('environment.put',id='fixture-env',kind='browser',origins=[origin],interactive_policy=policy_for(endpoint))
        call('account.put',id='fixture',environment_id='fixture-env')
        one={'sku':'1111111','zip':'02108','store':'7'}
        two={'sku':'2222222','zip':'55423','store':'8'}
        three={'sku':'3333333','zip':'10001','store':'3'}
        print('Capturing discovery and building Go workflow',flush=True)
        active=capture(); discovery=navigate_and_observe(one); stop(); active=None
        source=(ROOT/'examples/bestbuy-fulfillment/workflow.go').read_text().removeprefix('//go:build ignore\n\n')
        version=call('workflow.create',account_id='fixture',name='composite-fixture',mode='interactive',transport='cua',
            operations=['browser.navigate','browser.json_snapshot'],read_only=True,requires_auth=False,timeout_seconds=45,
            allowed_origins=[],evidence=[discovery['outcome_evidence']],source=source)
        version=call('workflow.build',account_id='fixture',version_id=version['id'])
        report['unvalidated_run_refused']=refused(lambda:call('workflow.run',account_id='fixture',version_id=version['id'],input=three),'built and validated')
        print('Capturing fresh independent outcomes for distinct inputs',flush=True)
        active=capture()
        bad={'sku':'4444444','zip':'02108','store':'7'}; navigate(bad)
        report['duplicate_provider_record_refused']=refused(lambda:call('capture.action',account_id='fixture',run_id=active,tool='browser_json_snapshot',arguments={'input':bad}),'composite array length mismatch')
        bad={'sku':'5555555','zip':'02108','store':'7'}; navigate(bad)
        report['conflicting_provider_sku_refused']=refused(lambda:call('capture.action',account_id='fixture',run_id=active,tool='browser_json_snapshot',arguments={'input':bad}),'composite response assertion mismatch')
        cases=[navigate_and_observe(one),navigate_and_observe(two)]
        altered=copy.deepcopy(cases); altered[0]['expected']['shipping_eligible']=False
        report['forged_value_refused']=refused(lambda:call('workflow.validate',account_id='fixture',version_id=version['id'],cases=altered),'expected result does not match protected')
        altered=copy.deepcopy(cases); altered[0]['input']['zip']='02109'
        report['wrong_query_binding_refused']=refused(lambda:call('workflow.validate',account_id='fixture',version_id=version['id'],cases=altered),'expected result does not match protected')
        altered=copy.deepcopy(cases); altered[0]['outcome_evidence']=cases[1]['outcome_evidence']
        report['wrong_sku_evidence_refused']=refused(lambda:call('workflow.validate',account_id='fixture',version_id=version['id'],cases=altered),'expected result does not match protected')
        version=call('workflow.validate',account_id='fixture',version_id=version['id'],cases=cases)
        assert version['validated'] and all(x['match'] for x in version['validation']),version
        report['validation']=version['validation']; report['validation_capture']=stop(); active=None
        release=call('workflow.promote',account_id='fixture',version_id=version['id'],expected_revision=0)
        assert release['revision']==1, release
        print('Running promoted workflow for a held-out input',flush=True)
        job=wait(call('workflow.run',account_id='fixture',workflow_name='composite-fixture',input=three))
        assert job['state']=='completed' and job['result']['output']==expected(three),job
        report.update(version_id=version['id'],release=release,execution=job,status='passed')
    finally:
        if active:
            try: call('capture.stop',account_id='fixture',run_id=active)
            except Exception: report['cleanup_unresolved']=True
        for process in (service,provider):
            if process and process.poll() is None:
                process.terminate()
                try: process.wait(timeout=45)
                except subprocess.TimeoutExpired: process.kill(); process.wait(); report['forced_shutdown']=True
        log.close()
        for key,value in saved.items():
            if value is None: os.environ.pop(key,None)
            else: os.environ[key]=value
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'status':report['status'],'report':str(args.output)}),flush=True)


if __name__=='__main__': main()
