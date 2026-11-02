#!/usr/bin/env python3
"""Controlled interactive-broker checks; this does not validate Best Buy."""
import copy
import http.server
import json
import os
import pathlib
import subprocess
import tempfile
import threading

root = pathlib.Path(__file__).resolve().parents[2]
sample = {
    'sku':'6458411', 'shipping_sku':'6458411', 'zip':'55423', 'store':'7',
    'condition':'NEW', 'shipping_condition':'NEW', 'store_name':'Roseville', 'store_zip':'55113',
    'pickup_eligible':True, 'instore_inventory_available':True, 'shipping_eligible':True,
    'pickup_records':[{'sku':'6458411','store':{'storeId':'7','name':'Roseville','zip':'55113'},
                       'ispuAvailability':[{'condition':'NEW','pickupEligible':True,'instoreInventoryAvailable':True}]}],
    'shipping_records':[{'sku':'6458411','destinationZipCode':'55423',
                         'shippingAvailability':[{'condition':'NEW','shippingEligible':True}]}],
}
requests = []
mode = {'result':sample}


class Broker(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == '/v1/call'
        assert self.headers.get('Authorization') == 'Bearer fixture-token'
        request=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        requests.append(request)
        assert request['operation'] in ('browser.navigate','browser.json_snapshot')
        result = {} if request['operation']=='browser.navigate' else mode['result']
        raw=json.dumps({'result':result},separators=(',',':')).encode()
        self.send_response(200); self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)

    def log_message(self, *_): pass


server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Broker)
thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
env=dict(os.environ,WORKFLOW_INTERACTIVE_URL='http://127.0.0.1:'+str(server.server_port),WORKFLOW_INTERACTIVE_TOKEN='fixture-token')
env.pop('WORKFLOW_BROKER_SOCKET',None)
try:
    with tempfile.TemporaryDirectory(prefix='bestbuy-source-test-') as tmp:
        binary=pathlib.Path(tmp)/'workflow'
        subprocess.run([str(root/'work/tools/go/bin/go'),'build','-o',str(binary),str(root/'examples/bestbuy-fulfillment/workflow.go')],cwd=root,check=True)
        def run(value): return subprocess.run([str(binary)],input=json.dumps(value),capture_output=True,text=True,env=env,timeout=20)
        input_data={'sku':'6458411','zip':'55423','store':'7'}
        result=run(input_data); assert result.returncode==0,result.stderr
        assert json.loads(result.stdout)==sample
        assert [x['operation'] for x in requests[-2:]]==['browser.navigate','browser.json_snapshot']
        for mutate in (
            lambda x:x.update(sku='9999999'),
            lambda x:x.update(zip='02108'),
            lambda x:x.update(pickup_records=[]),
            lambda x:x['pickup_records'].append(copy.deepcopy(x['pickup_records'][0])),
            lambda x:x['pickup_records'][0]['ispuAvailability'].append(copy.deepcopy(x['pickup_records'][0]['ispuAvailability'][0])),
            lambda x:x['pickup_records'][0]['store'].update(storeId='8'),
            lambda x:x['shipping_records'][0]['shippingAvailability'][0].update(condition='OPEN_BOX'),
            lambda x:x.update(shipping_eligible=None),
            lambda x:x.update(instore_inventory_available=False),
        ):
            mode['result']=copy.deepcopy(sample);mutate(mode['result']);assert run(input_data).returncode!=0
        mode['result']=sample
        before=len(requests)
        for invalid in ({'sku':'1/2','zip':'55423','store':'7'},{'sku':'6458411','zip':'1234','store':'7'},
                        {'sku':'6458411','zip':'55423','store':'07'},{'sku':'6458411','zip':'55423','store':'7','extra':True}):
            assert run(invalid).returncode!=0
        assert len(requests)==before
        print('Best Buy source controlled checks passed')
finally:
    server.shutdown();thread.join();server.server_close()
