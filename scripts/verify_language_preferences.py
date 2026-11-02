#!/usr/bin/env python3
"""Real Cua language preferences and owner-configured broker language headers."""
import json,os,socket,subprocess,threading,time,uuid
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlsplit,parse_qs
from client import call,ROOT
HTML='''<!doctype html><meta charset="utf-8"><title>Language preference fixture</title>
<style>body{font:14px system-ui;margin:15px}pre{white-space:pre-wrap;overflow-wrap:anywhere}input,button{font:inherit}</style>
<h1>Language preferences</h1><pre id="diagnostics"></pre>
<label>Query <input id="query" aria-label="Query"></label><button id="lookup">Look up</button><pre id="result"></pre>
<script>
const server=SERVER_OBSERVATION;
document.querySelector('#diagnostics').textContent=JSON.stringify({language:navigator.language,languages:navigator.languages,locale:Intl.NumberFormat().resolvedOptions().locale,user_agent:navigator.userAgent,platform:navigator.platform,ua_data:navigator.userAgentData?.toJSON(),server});
document.querySelector('#lookup').onclick=async()=>{const q=document.querySelector('#query').value;const r=await fetch('/outcome?query='+encodeURIComponent(q));document.querySelector('#result').textContent=JSON.stringify(await r.json())};
</script>'''
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  path=urlsplit(self.path)
  if path.path=='/outcome':
   query=parse_qs(path.query).get('query',[''])[0];header=self.headers.get('Accept-Language','')
   greeting='Bonjour' if header.startswith('fr') else 'こんにちは' if header.startswith('ja') else 'Hello'
   raw=json.dumps({'query':query,'greeting':greeting,'accept_language':header},ensure_ascii=False).encode();mime='application/json; charset=utf-8'
  else:
   observation={'accept_language':self.headers.get('Accept-Language',''),'user_agent':self.headers.get('User-Agent',''),'sec_ch_ua':self.headers.get('Sec-CH-UA',''),'sec_ch_platform':self.headers.get('Sec-CH-UA-Platform',''),'sec_ch_mobile':self.headers.get('Sec-CH-UA-Mobile','')}
   raw=HTML.replace('SERVER_OBSERVATION',json.dumps(observation)).encode();mime='text/html; charset=utf-8'
  self.send_response(200);self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(raw)));self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(raw)
 def log_message(self,*args):pass

def main():
 state=ROOT/'work'/('language-preferences-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 fixture=ThreadingHTTPServer(('127.0.0.1',0),Handler);threading.Thread(target=fixture.serve_forever,daemon=True).start();origin=f'http://127.0.0.1:{fixture.server_port}'
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
 log=(state/'service.log').open('w');process=None;active=None;report={'status':'incomplete','scope':'controlled local page; Cua-owned Chromium on macOS','state_directory':str(state),'runs':[]}
 configs=[None,{'languages':['fr-FR','fr','en'],'locale':'en-US'},{'languages':['ja-JP','ja','en'],'locale':'de-DE'}]
 def start():
  p=subprocess.Popen([str(ROOT/'work/workflow-languages'),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return p
   except Exception:
    if p.poll() is not None:raise RuntimeError('Service exited')
    time.sleep(.1)
  raise RuntimeError('Service readiness timeout')
 def action(tool,**args):return call('capture.action',account_id=active[0],run_id=active[1],tool=tool,arguments=args)
 def json_nodes(snap):
  values=[]
  for n in snap['result']['content_refs']:
   if n.get('frame')=='main' and n.get('visibility')=='in_viewport' and isinstance(n.get('name'),str) and n['name'].startswith('{'):values.append(json.loads(n['name']))
  return values
 def lookup(query):
  snap=action('get_browser_state',snapshot_format='semantic_v2');ref=next(n['ref'] for n in snap['result']['refs'] if n['role']=='textbox' and n['name']=='Query')
  action('browser_type',ref=ref,text=query,replace=True)
  snap=action('get_browser_state',snapshot_format='semantic_v2');ref=next(n['ref'] for n in snap['result']['refs'] if n['role']=='button' and n['name']=='Look up');action('browser_click',ref=ref)
  for _ in range(10):
   snap=action('get_browser_state',snapshot_format='semantic_v2')
   values=[v for v in json_nodes(snap) if v.get('query')==query]
   if len(values)==1:return {'input':{'query':query},'expected':values[0],'outcome_evidence':snap['evidence_ref']}
   time.sleep(.1)
  raise AssertionError('Visible language outcome unavailable')
 def finish():
  call('capture.stop',account_id=active[0],run_id=active[1]);record=call('capture.get',account_id=active[0],run_id=active[1]);assert record['state']=='completed' and not record.get('cleanup_error'),record;return record
 try:
  process=start()
  for i,cfg in enumerate(configs):
   extra={'browser_settings':cfg,'http_rules':[{'id':'language.lookup','url':origin+'/outcome','method':'GET','network':'loopback','read_only':True,'auth':False,'languages':cfg['languages'],'query':{'query':{'required':True,'max_bytes':100}},'max_calls':1,'max_response_bytes':4096}]} if cfg else {}
   call('environment.put',id=f'env-{i}',kind='browser',profile='languages-'+uuid.uuid4().hex[:10],origins=[origin],**extra)
   call('account.put',id=f'account-{i}',environment_id=f'env-{i}')
  for i in [0,1,2,1]:
   if len(report['runs'])==3:process.terminate();process.wait(timeout=30);process=start();report['service_restart']=True
   account=f'account-{i}';start_result=call('capture.start',account_id=account);active=(account,start_result['run_id'])
   action('browser_navigate',url=origin+'/');snap=action('get_browser_state',snapshot_format='semantic_v2')
   diagnostics=next(v for v in json_nodes(snap) if 'languages' in v)
   outcome=lookup('probe-'+str(i))
   requests=call('evidence.search',account_id=account,run_id=active[1],kind='Network.requestWillBeSent',limit=100)['events']
   request_refs=[active[1]+'/'+e['id'] for e in requests if e['data'].get('url','').startswith(origin+'/outcome?')]
   assert request_refs
   report['runs'].append({'account':account,'requested':configs[i],'diagnostics':diagnostics,'outcome':outcome,'request_evidence':request_refs,'receipt':start_result['capabilities'].get('browser_settings'),'capture':finish()});active=None
   print(json.dumps({'account':account,'diagnostics':diagnostics,'outcome':outcome['expected']},ensure_ascii=False),flush=True)
   if configs[i]:
    tags=configs[i]['languages'];header=','.join(tag if n==0 else f'{tag};q=0.{10-n}' for n,tag in enumerate(tags))
    assert diagnostics['language']==tags[0] and diagnostics['languages']==tags,diagnostics
    assert diagnostics['locale']==configs[i]['locale'] and diagnostics['server']['accept_language']==header,diagnostics
    assert outcome['expected']['accept_language']==header,outcome
    baseline=report['runs'][0]['diagnostics']
    for key in ['user_agent','platform','ua_data']:assert diagnostics[key]==baseline[key],(key,baseline,diagnostics)
    for key in ['user_agent','sec_ch_ua','sec_ch_platform','sec_ch_mobile']:assert diagnostics['server'][key]==baseline['server'][key],(key,baseline,diagnostics)
  report['workflows']=[]
  for i in [1,2]:
   account=f'account-{i}';discovery=report['runs'][i]
   version=call('workflow.create',account_id=account,name=f'localized-lookup-{i}',description='Observed localized read with fixed owner language preferences',mode='http',transport='broker',read_only=True,requires_auth=False,timeout_seconds=5,operations=['language.lookup'],allowed_origins=[origin],evidence=discovery['request_evidence'],source=(ROOT/'examples/languagecatalog/workflow.go').read_text())
   version=call('workflow.build',account_id=account,version_id=version['id'])
   active=(account,call('capture.start',account_id=account)['run_id']);assert active[1]!=discovery['capture']['run_id']
   action('browser_navigate',url=origin+'/');cases=[lookup(q) for q in ['first','second','held-out']];coverage=finish();active=None
   version=call('workflow.validate',account_id=account,version_id=version['id'],cases=cases[:2]);assert version['validated'],version
   report['workflows'].append({'account':account,'version':version,'fresh_cases':cases,'capture':coverage})
  process.terminate();process.wait(timeout=30);process=start();report['workflow_service_restart']=True
  for workflow in report['workflows']:
   account=workflow['account'];held=workflow['fresh_cases'][2]
   job=call('workflow.run',account_id=account,version_id=workflow['version']['id'],input=held['input'])
   deadline=time.monotonic()+20
   while time.monotonic()<deadline:
    job=call('job.get',account_id=account,job_id=job['id'])
    if job['state'] not in ['queued','running']:break
    time.sleep(.1)
   assert job['state']=='completed' and job['result']['output']==held['expected'],job
   assert job['result']['broker']['calls']=={'language.lookup':1},job
   workflow['execution']=job
  report['status']='passed'
 finally:
  if active:
   try:call('capture.stop',account_id=active[0],run_id=active[1])
   except Exception:pass
  if process and process.poll() is None:process.terminate();process.wait(timeout=30)
  fixture.shutdown();log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/language-preferences-verification.json').write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n')
 print(json.dumps({'status':report['status'],'runs':len(report['runs'])}),flush=True)
if __name__=='__main__':main()
