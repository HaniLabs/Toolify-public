#!/usr/bin/env python3
"""Real browser console/source/screenshot checks with private, test-owned services."""
from client import next_evidence_after
import datetime,base64,collections,hashlib,json,pathlib,socket,subprocess,threading,time,urllib.request,urllib.error,uuid
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
ROOT=pathlib.Path(__file__).resolve().parents[1]
HTML=b'''<!doctype html><title>Evidence fixture</title><link rel="stylesheet" href="/style.css"><h1>Browser evidence</h1><button id="load">Load details</button><pre id="result">Ready</pre><script src="/app.js"></script>'''
JS=b'''console.log('fixture-private-console');
console.log(JSON.stringify({operation:'ready',token:'fixture-private-token'}));
document.querySelector('#load').onclick=async()=>{const r=await fetch('/data');document.querySelector('#result').textContent=JSON.stringify(await r.json());setTimeout(()=>{throw new Error('fixture-private-exception')},0)};'''
CSS=b'body{font:24px system-ui;margin:60px;background:#eef3f7}button{font:inherit;padding:12px}pre{padding:20px;background:white}'
class Fixture(BaseHTTPRequestHandler):
 def do_GET(self):
  content={'/':(HTML,'text/html'),'/app.js':(JS,'text/javascript'),'/style.css':(CSS,'text/css'),'/data':(b'{"items":3,"status":"verified"}','application/json')}.get(self.path)
  if content is None:self.send_error(404);return
  body,mime=content;self.send_response(200);self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def log_message(self,*args):pass
def main():
 suffix=uuid.uuid4().hex[:10];state=ROOT/'work'/('browser-evidence-'+suffix);state.mkdir()
 fixture=ThreadingHTTPServer(('127.0.0.1',0),Fixture);threading.Thread(target=fixture.serve_forever,daemon=True).start();origin=f'http://127.0.0.1:{fixture.server_port}'
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';log=open(state/'service.log','w');process=subprocess.Popen([str(ROOT/'work/workflow'),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
 def call(op,**args):
  req=urllib.request.Request(endpoint+'/v1/call',data=json.dumps({'operation':op,'arguments':args}).encode(),headers={'Authorization':'Bearer '+(state/'owner.token').read_text().strip(),'Content-Type':'application/json'})
  try:
   with urllib.request.urlopen(req,timeout=60) as r:return json.load(r)['result']
  except urllib.error.HTTPError as e:raise RuntimeError(e.read().decode()) from e
 try:
  for _ in range(100):
   try:call('capabilities');break
   except (FileNotFoundError,ConnectionError,urllib.error.URLError):time.sleep(.05)
  else:raise RuntimeError('service did not start')
  call('environment.put',id='env',kind='browser',origins=[origin],capture_screenshots=True)
  call('account.put',id='a',environment_id='env')
  capture=call('capture.start',account_id='a');run=capture['run_id']
  def action(tool,**args):return call('capture.action',account_id='a',run_id=run,tool=tool,arguments=args)
  action('browser_navigate',url=origin+'/')
  snapshot=action('get_browser_state',snapshot_format='semantic_v2')
  ref=next(r['ref'] for r in snapshot['result']['refs'] if r['role']=='button' and r['name']=='Load details')
  click=action('browser_click',ref=ref)
  assert click['before_state'],'missing automatic before-state observation'
  for _ in range(30):
   snapshot=action('get_browser_state',snapshot_format='semantic_v2')
   if any(isinstance(r.get('name'),str) and r['name'].startswith('{') and json.loads(r['name'])=={'items':3,'status':'verified'} for r in snapshot['result']['content_refs']):break
   time.sleep(.1)
  else:raise RuntimeError('visible result missing')
  assert snapshot['images'],'Cua PNG missing from action result'
  for _ in range(30):
   exceptions=call('evidence.search',account_id='a',run_id=run,kind='Runtime.exceptionThrown')['events']
   sources=call('evidence.search',account_id='a',run_id=run,kind='Debugger.source')['events']
   if exceptions and any(e.get('protected_artifact') for e in sources):break
   time.sleep(.1)
  coverage=call('capture.stop',account_id='a',run_id=run)
  events=[];after=0
  while True:
   response=call('evidence.search',account_id='a',run_id=run,after=after,limit=200)
   rows=response['events'];events+=rows
   next_after=next_evidence_after(response,after)
   if next_after is None:break
   after=next_after
  kinds=collections.Counter(e['kind'] for e in events)
  for kind in ['Runtime.consoleAPICalled','Runtime.exceptionThrown','Debugger.source','Page.resource','ui.screenshot','ui.snapshot.before']:assert kinds[kind]>0,(kind,kinds)
  public=json.dumps(events)
  for secret in ['fixture-private-console','fixture-private-token','fixture-private-exception']:assert secret not in public,secret+' leaked into ordinary evidence'
  console=next(e for e in events if e['kind']=='Runtime.consoleAPICalled');assert console['clock']['unit']=='unix-milliseconds'
  assert abs((datetime.datetime.fromisoformat(console['clock']['normalized'].replace('Z','+00:00'))-datetime.datetime.fromisoformat(console['received'].replace('Z','+00:00'))).total_seconds())<60
  source=next(e for e in events if e['kind']=='Debugger.source' and e['data'].get('url')==origin+'/app.js' and e.get('protected_artifact'))
  code=call('evidence.artifact',account_id='a',event_ref=run+'/'+source['id']);assert code['text'].encode()==JS
  image=call('evidence.artifact',account_id='a',event_ref=snapshot['images'][0]);pixels=base64.b64decode(image['data'],validate=True);assert hashlib.sha256(pixels).hexdigest()==image['sha256'];(ROOT/'outputs/browser-evidence.png').write_bytes(pixels)
  # MCP must deliver pixels as a native image block, rather than base64 in text.
  req={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'evidence_artifact','arguments':{'account_id':'a','event_ref':snapshot['images'][0]}}}
  mcp=subprocess.run([str(ROOT/'work/workflow'),'mcp','--state',str(state),'--url',endpoint],input=json.dumps(req)+'\n',capture_output=True,text=True,check=True)
  response=json.loads(mcp.stdout);assert response['result']['content'][1]['type']=='image' and response['result']['content'][1]['data']==image['data']
  trace=ROOT/'outputs'/('browser-evidence-trace-'+suffix)
  exported=subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'integrations/bench_export.py'),'--run',run,'--account','a','--output',str(trace),'--url',endpoint,'--token-file',str(state/'owner.token'),'--include-images'],text=True,capture_output=True,check=True)
  export=json.loads(exported.stdout);assert export['images']==kinds['ui.screenshot']
  report={'real_cua_browser':True,'controlled_fixture':True,'run_id':run,'runtime_metadata':next(e['data'] for e in events if e['kind']=='capture.start'),'event_counts':dict(kinds),'coverage':coverage,'free_text_and_known_secret_redaction':True,'runtime_wall_clock_units_verified':True,'captured_script_matches_fixture':True,'automatic_before_state':click['before_state'],'png_sha256':image['sha256'],'mcp_native_image':True,'bench':export,'screenshot':'browser-evidence.png','private_state':str(state)}
  out=ROOT/'outputs/browser-evidence-checks.json';out.write_text(json.dumps(report,indent=2));print(json.dumps({'report':str(out),'event_counts':dict(kinds),'images':export['images']},indent=2))
 finally:
  if process.poll() is None:process.terminate();process.wait(timeout=15)
  fixture.shutdown();fixture.server_close();log.close()
if __name__=='__main__':main()
