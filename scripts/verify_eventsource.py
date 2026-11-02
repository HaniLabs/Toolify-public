#!/usr/bin/env python3
"""Real Cua EventSource evidence and existing agent-authored interactive Go.
No result HTTP API, injected browser evaluation, or trace-to-source compiler.
"""
import collections,json,os,socket,subprocess,threading,time,urllib.parse,uuid
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from client import ROOT,call
from verify_fixture import Browser
from verify_websocket import rows,wait_rows,wait_job

HTML='''<!doctype html><meta charset="utf-8"><title>EventSource catalog</title>
<h1>Streaming catalog</h1><label>Search products<input aria-label="Search products" id="q"></label><button id="search">Search</button>
<button id="worker">Start worker stream</button><button id="reconnect">Start reconnect stream</button><button id="localredirect">Start local redirect</button><button id="redirect">Start redirected stream</button><pre id="result"></pre><p id="status"></p>
<script>
const worker=new Worker('/worker.js');
document.querySelector('#search').onclick=()=>{const s=new EventSource('/events?query='+encodeURIComponent(document.querySelector('#q').value));s.onmessage=e=>{const p=JSON.parse(e.data);if(p.result){document.querySelector('#result').textContent=JSON.stringify(p.result);s.close();}}};
document.querySelector('#worker').onclick=()=>worker.postMessage('start');
document.querySelector('#reconnect').onclick=()=>{const s=new EventSource('/reconnect');s.onmessage=e=>{if(JSON.parse(e.data).connection===2){s.close();document.querySelector('#status').textContent='Reconnected';}}};
document.querySelector('#localredirect').onclick=()=>{const s=new EventSource('/localredirect');s.onmessage=e=>{s.close();document.querySelector('#status').textContent='Local redirect observed';}};
document.querySelector('#redirect').onclick=()=>{const s=new EventSource('/redirect');s.onmessage=e=>{s.close();document.querySelector('#status').textContent='Redirect observed';}};
</script>'''
WORKER="onmessage=()=>{const s=new EventSource('/events?query=worker');s.onmessage=e=>{if(JSON.parse(e.data).result)s.close();}};"
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def do_GET(self):
  u=urllib.parse.urlsplit(self.path)
  if u.path=='/localredirect':
   self.send_response(302);self.send_header('Location','/events?query=redirect');self.end_headers();return
  if u.path=='/redirect':
   self.send_response(302);self.send_header('Location',self.server.other+'/outside');self.end_headers();return
  if u.path in ['/events','/reconnect','/outside']:
   self.send_response(200);self.send_header('Content-Type','text/event-stream');self.send_header('Cache-Control','no-store');self.send_header('Access-Control-Allow-Origin','*');self.end_headers()
   query=urllib.parse.parse_qs(u.query).get('query',[''])[0]
   try:
    if u.path=='/reconnect':
     connection=2 if self.headers.get('Last-Event-ID')=='fixture-private-id' else 1
     data={'connection':connection,'token':'fixture-private-reconnect'}
     self.wfile.write(('retry: 100\nid: fixture-private-id\ndata: '+json.dumps(data)+'\n\n').encode());self.wfile.flush();return
    if u.path=='/outside':data={'outside':'must-not-be-recorded'}
    else:
     items=[{'name':name,'stock':stock} for name,stock in [('blue pen',12),('red notebook',3),('blue notebook',7)] if query.lower() in name]
     data={'result':{'query':query,'items':items,'total_stock':sum(x['stock'] for x in items)},'token':'fixture-private-payload'}
     self.wfile.write(b'event: fixture-private-event\nid: fixture-private-name\ndata: fixture-private-text\n\n');self.wfile.flush()
    self.wfile.write(('id: fixture-private-id\ndata: '+json.dumps(data)+'\n\n').encode());self.wfile.flush()
    time.sleep(.25)
   except (BrokenPipeError,ConnectionResetError):pass
   return
  body=(WORKER if u.path=='/worker.js' else HTML).encode()
  self.send_response(200);self.send_header('Content-Type','text/javascript' if u.path=='/worker.js' else 'text/html');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)

def main():
 state=ROOT/'work'/('eventsource-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 servers=[ThreadingHTTPServer(('127.0.0.1',0),Handler) for _ in range(2)]
 origin=f'http://127.0.0.1:{servers[0].server_port}';servers[0].other=f'http://127.0.0.1:{servers[1].server_port}'
 for server in servers:threading.Thread(target=server.serve_forever,daemon=True).start()
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';binary=str(ROOT/'work/workflow-eventsource');log=(state/'service.log').open('w');process=None;browser=None
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 report={'private_state':str(state),'controlled_fixture':True,'scope':'Native EventSource messages in owned Chromium page/dedicated worker; existing agent-authored Go uses Cua, not standalone SSE execution'}
 def start():
  nonlocal process
  process=subprocess.Popen([binary,'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:
    if process.poll() is not None:raise RuntimeError('service exited')
    time.sleep(.1)
  raise RuntimeError('service unavailable')
 try:
  start()
  policy={'read_only_assurance':True,'read_page':True,'pages':{'catalog':origin+'/'},'controls':{'query':{'page':'catalog','role':'textbox','name':'Search products','action':'type'},'search':{'page':'catalog','role':'button','name':'Search','action':'click'}},'max_calls':32,'max_text_bytes':200}
  call('environment.put',id='env',kind='browser',origins=[origin],collectors=['cdp-eventsource','cdp-workers'],interactive_policy=policy)
  call('account.put',id='a',environment_id='env')
  browser=Browser('a');run=browser.run;report['run_id']=run;browser.action('browser_navigate',url=origin)
  wait_rows('a',run,'Target.observerReady',1,lambda e:e['data'].get('state')=='observing')
  browser.click('Start worker stream')
  observed=[browser.search(q) for q in ['blue','notebook']]
  browser.click('Start reconnect stream')
  reconnect=wait_rows('a',run,'Network.eventSourceMessageReceived',2,lambda e:'connection' in e['data'].get('payload_json',{}))
  assert {e['data']['payload_json']['connection'] for e in reconnect}=={1,2}
  assert len({e['request_id'] for e in reconnect})==2
  browser.click('Start local redirect');wait_rows('a',run,'Network.eventSourceMessageReceived',1,lambda e:e['data'].get('payload_json',{}).get('result',{}).get('query')=='redirect')
  browser.click('Start redirected stream')
  for _ in range(30):
   if any(n.get('name')=='Redirect observed' for n in browser.snap()['result']['content_refs']):break
   time.sleep(.1)
  else:raise AssertionError('outside-origin stream did not reach page')
  coverage=browser.stop();browser=None;events=rows('a',run)
  assert coverage['coverage']['modules']['cdp-eventsource']=='enabled' and coverage['coverage']['modules']['cdp-network']=='disabled'
  assert 'fixture-private-' not in json.dumps(events) and 'must-not-be-recorded' not in json.dumps(events)
  messages=[e for e in events if e['kind']=='Network.eventSourceMessageReceived'];assert any(e['target_type']=='worker' and e.get('session_id') for e in messages)
  page=[e for e in messages if e['target_type']=='page' and e['data'].get('payload_json',{}).get('result',{}).get('query') in ['blue','notebook']];assert len(page)==2
  for e in page:
   raw=json.loads(call('evidence.artifact',account_id='a',event_ref=run+'/'+e['id'])['text']);assert json.loads(raw['params']['data'])['token']=='fixture-private-payload'
   assert e['data']['payload_json']['token']=='[REDACTED]' and e['clock']['source']=='cdp-monotonic'
  free=next(e for e in messages if 'payload_json' not in e['data']);raw=json.loads(call('evidence.artifact',account_id='a',event_ref=run+'/'+free['id'])['text']);assert raw['params']['data']=='fixture-private-text'
  request=next(e for e in events if e['kind']=='EventSource.requestObserved')
  try:call('evidence.artifact',account_id='a',event_ref=run+'/'+request['id'])
  except RuntimeError as e:assert 'category cannot be retrieved' in str(e)
  else:raise AssertionError('request headers disclosed')
  assert coverage['coverage']['missing'].get('eventsource request origin not configured',0)>0,coverage
  print('Real page/worker messages, reconnect, redirect exclusion and protected artifacts passed',flush=True)
  spec={'account_id':'a','name':'streaming-catalog','mode':'interactive','transport':'cua','read_only':True,'timeout_seconds':60,'operations':['browser.navigate','browser.type','browser.click','browser.snapshot'],'evidence':[o['outcome_evidence'] for o in observed]+[run+'/'+e['id'] for e in page],'source':(ROOT/'examples/interactivecatalog/workflow.go').read_text()}
  version=call('workflow.create',**spec);call('workflow.build',account_id='a',version_id=version['id'])
  browser=Browser('a');browser.action('browser_navigate',url=origin);cases=[{k:v for k,v in browser.search(q).items() if k!='click_action'} for q in ['red','pen','missing']]
  version=call('workflow.validate',account_id='a',version_id=version['id'],cases=cases);assert version['validated'];browser.stop();browser=None
  call('environment.put',id='off',kind='browser',origins=[origin],collectors=['cdp-network'])
  call('account.put',id='other',environment_id='off');assert rows('other',run)==[]
  browser=Browser('other');off_run=browser.run;browser.action('browser_navigate',url=origin);browser.search('blue');off=browser.stop();browser=None
  assert not any(e['kind']=='Network.eventSourceMessageReceived' for e in rows('other',off_run)) and off['coverage']['modules']['cdp-eventsource']=='disabled'
  req={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'evidence_search','arguments':{'account_id':'a','run_id':run,'target_id':page[0]['target_id'],'request_id':page[0]['request_id']}}}
  mcp=json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(req)+'\n',capture_output=True,text=True,check=True).stdout)['result'];assert not mcp.get('isError')
  selected=json.loads(mcp['content'][0]['text'])['events'];assert selected and all(e['request_id']==page[0]['request_id'] and e['target_id']==page[0]['target_id'] for e in selected)
  trace=state/'trace';bench=json.loads(subprocess.run([str(ROOT/'work/venv/bin/python'),'integrations/bench_export.py','--run',run,'--account','a','--output',str(trace),'--url',endpoint,'--token-file',str(state/'owner.token')],capture_output=True,text=True,check=True).stdout)
  from datasets import load_from_disk
  restored=[json.loads(x['data_json']) for x in load_from_disk(trace)]
  identity=lambda e:(e['id'],e.get('request_id'),e.get('target_id'),e.get('session_id'))
  assert [identity(e) for e in restored]==[identity(e) for e in events]
  process.terminate();process.wait(timeout=45);start();assert [identity(e) for e in rows('a',run)]==[identity(e) for e in events]
  job=wait_job('a',call('workflow.run',account_id='a',version_id=version['id'],input={'query':'notebook'}));assert job['state']=='completed' and job['result']['output']==observed[1]['expected'],job
  routine=call('capture.get',account_id='a',run_id=job['capture_run_id']);assert routine['state']=='completed' and not routine.get('cleanup_error')
  assert any(e['kind']=='Network.eventSourceMessageReceived' for e in rows('a',job['capture_run_id']))
  process.terminate();process.wait(timeout=45);assert 'DATA RACE' not in (state/'service.log').read_text()
  report.update(status='passed',coverage=coverage,event_counts=dict(collections.Counter(e['kind'] for e in events)),page_worker_messages=True,reconnect_distinct_requests=True,redirect_outside_scope_excluded=True,protected_artifacts=True,request_artifact_refused=True,account_isolation=True,opt_out=True,mcp_filters=True,bench=bench,bench_roundtrip=True,restart_roundtrip=True,version_id=version['id'],validation=version['validation'],routine_job=job)
 finally:
  if browser:
   try:browser.stop()
   except Exception as e:report['cleanup_error']=str(e)
  if process and process.poll() is None:process.terminate();process.wait(timeout=45)
  for server in servers:server.shutdown();server.server_close()
  log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/eventsource-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report.get('status'),'report':'outputs/eventsource-checks.json'}))
if __name__=='__main__':main()
