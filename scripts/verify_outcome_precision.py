#!/usr/bin/env python3
"""Exact decimal regression with actual Cua snapshots and agent-authored saved Go.
The isolated fixture displays the raw HTTP response text, never a JS float roundtrip.
"""
import argparse,copy,hashlib,http.server,json,os,pathlib,socket,subprocess,threading,time,urllib.parse,urllib.request,urllib.error,uuid
from client import ROOT,call
from verify_fixture import Browser,wait_job

AMOUNT='0.10000000000000001'
PAGE=b'''<!doctype html><html><body><label>Search products<input aria-label="Search products" id="query"></label><button id="search">Search</button><pre id="result"></pre><script>document.querySelector('#search').onclick=async()=>{const r=await fetch('/api/precision?q='+encodeURIComponent(document.querySelector('#query').value));document.querySelector('#result').textContent=await r.text();};</script></body></html>'''
class Fixture(http.server.BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def do_GET(self):
  u=urllib.parse.urlsplit(self.path)
  if u.path=='/':body=PAGE;mime='text/html'
  elif u.path=='/api/precision':body=('{"query":'+json.dumps(urllib.parse.parse_qs(u.query).get('q',[''])[0])+',"amount":'+AMOUNT+'}').encode();mime='application/json'
  else:self.send_error(404);return
  self.send_response(200);self.send_header('Content-Type',mime);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
class PrecisionBrowser(Browser):
 def navigate(self):return self.action('browser_navigate',url=self.origin+'/')
 def search(self,query):
  ref=next(r['ref'] for r in self.snap()['result']['refs'] if r['role']=='textbox' and r['name']=='Search products')
  self.action('browser_type',ref=ref,text=query,replace=True);self.click('Search')
  for _ in range(30):
   snapshot=self.snap()
   for r in snapshot['result']['content_refs']:
    text=r.get('name','')
    if isinstance(text,str) and text.startswith('{') and json.loads(text).get('query')==query:
     assert '"amount":'+AMOUNT in text
     return {'input':{'query':query},'expected':text,'outcome_evidence':snapshot['evidence_ref']}
   time.sleep(.1)
  raise RuntimeError('Exact visible result unavailable')

def main():
 p=argparse.ArgumentParser();p.add_argument('--binary',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/outcome-precision-cua.json');args=p.parse_args();binary=args.binary.resolve()
 state=ROOT/'work'/('outcome-precision-'+uuid.uuid4().hex[:8]);state.mkdir(mode=0o700)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 fixture=http.server.ThreadingHTTPServer(('127.0.0.1',0),Fixture);thread=threading.Thread(target=fixture.serve_forever,daemon=True);thread.start();origin='http://127.0.0.1:'+str(fixture.server_port);PrecisionBrowser.origin=origin
 url=f'http://127.0.0.1:{port}';saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=url
 log=(state/'service.log').open('w');process=None;checks={};report={'status':'running','controlled_fixture':True,'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'checks':checks}
 def launch():
  nonlocal process
  process=subprocess.Popen([str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],cwd=ROOT,stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except (OSError,RuntimeError):assert process.poll() is None;time.sleep(.1)
  raise RuntimeError('Private coordinator unavailable')
 def exact_call(op,arguments,raw_fields=()):
  # Insert explicit raw JSON literals; the harness never rounds them via Python floats.
  payload=json.dumps({'operation':op,'arguments':arguments})
  for marker,raw in raw_fields:payload=payload.replace(json.dumps(marker),raw)
  request=urllib.request.Request(url+'/v1/call',data=payload.encode(),headers={'Authorization':'Bearer '+os.environ['WORKFLOW_TOKEN'],'Content-Type':'application/json'})
  try:
   with urllib.request.urlopen(request,timeout=905) as response:wire=response.read().decode()
  except urllib.error.HTTPError as e:raise RuntimeError(e.read().decode()) from e
  return json.loads(wire)['result'],wire
 def validate(version,cases,rounded=False):
  values=copy.deepcopy(cases);fields=[]
  for i,c in enumerate(values):raw=c['expected'];marker='RAW_EXPECTED_'+str(i);c['expected']=marker;fields.append((marker,raw.replace(AMOUNT,'0.1') if rounded else raw))
  return exact_call('workflow.validate',{'account_id':'precision','version_id':version['id'],'cases':values},fields)
 def denied(fn,phrase):
  try:fn()
  except RuntimeError as e:assert phrase in str(e),str(e);return
  raise AssertionError('Unexpected admission')
 try:
  launch();rule={'id':'precision.lookup','url':origin+'/api/precision','method':'GET','network':'loopback','read_only':True,'auth':False,'query':{'q':{'required':True,'max_bytes':200}},'max_calls':1,'max_response_bytes':65536}
  call('environment.put',id='env',kind='browser',origins=[origin],http_rules=[rule]);call('account.put',id='precision',environment_id='env')
  browser=PrecisionBrowser('precision')
  try:
   browser.navigate();discovered=browser.search('discover');rows=call('evidence.search',account_id='precision',run_id=browser.run,kind='Network.requestWillBeSent')['events'];refs=[r['run_id']+'/'+r['id'] for r in rows if '/api/precision?' in r['data']['url']]
  finally:browser.stop()
  assert refs;report['discovery']=discovered
  source=(ROOT/'examples/precision/workflow.go').read_text();spec={'account_id':'precision','name':'precision','description':'Exact decimal outcome from controlled fixture','mode':'http','read_only':True,'requires_auth':False,'transport':'broker','operations':['precision.lookup'],'timeout_seconds':5,'allowed_origins':[origin],'source':source,'evidence':refs}
  good=call('workflow.create',**spec);good=call('workflow.build',account_id='precision',version_id=good['id'])
  badsource=source.replace('_, err = os.Stdout.Write(body)','var rounded any\n if err = json.Unmarshal(body, &rounded); err != nil { return err }\n err = json.NewEncoder(os.Stdout).Encode(rounded)')
  assert badsource!=source
  bad=call('workflow.create',**dict(spec,name='rounded',source=badsource));bad=call('workflow.build',account_id='precision',version_id=bad['id'])
  browser=PrecisionBrowser('precision')
  try:browser.navigate();cases=[browser.search(q) for q in ['first','second']]
  finally:browser.stop()
  report['cases']=cases;checks['exact_visible_json_observed_in_fresh_capture']=True
  denied(lambda:validate(good,cases,True),'outcome');checks['rounded_expected_rejected_against_protected_ui']=True
  bad,wire=validate(bad,cases);assert not bad['validated'] and all(not c['match'] for c in bad['validation']);checks['rounded_go_output_fails_both_cases']=True
  denied(lambda:call('workflow.promote',account_id='precision',workflow_name='rounded',version_id=bad['id'],expected_revision=0),'validat');checks['rounded_workflow_cannot_promote']=True
  refused=wait_job('precision',call('workflow.run',account_id='precision',version_id=bad['id'],input={'query':'third'}));assert refused['state']=='failed' and 'validat' in refused['error'] and not refused.get('result',{}).get('output');checks['rounded_workflow_cannot_execute']=True
  good,wire=validate(good,cases);assert good['validated'] and all(c['match'] for c in good['validation']) and AMOUNT in wire;checks['exact_go_output_validates']=True
  call('workflow.promote',account_id='precision',workflow_name='precision',version_id=good['id'],expected_revision=0);checks['exact_workflow_promoted']=True
  job=wait_job('precision',call('workflow.run',account_id='precision',workflow_name='precision',input={'query':'third'}));assert job['state']=='completed'
  _,wire=exact_call('job.get',{'account_id':'precision','job_id':job['id']});assert AMOUNT in wire;checks['saved_execution_preserves_decimal_token']=True
  process.terminate();process.wait(45);launch()
  job=wait_job('precision',call('workflow.run',account_id='precision',workflow_name='precision',input={'query':'restart'}));assert job['state']=='completed'
  _,wire=exact_call('job.get',{'account_id':'precision','job_id':job['id']});assert AMOUNT in wire;checks['restart_execution_preserves_decimal_token']=True
  for rounded in [True,False]:
   expected='{"query":"task","amount":'+('0.1' if rounded else AMOUNT)+'}'
   task,_=exact_call('task.create',{'account_id':'precision','description':'Read exact decimal','expected':'RAW_TASK','max_actions':30},[('RAW_TASK',expected)])
   task=call('task.start',account_id='precision',task_id=task['id']);browser=PrecisionBrowser('precision',task['run_id'])
   try:
    browser.navigate();outcome=browser.search('task')
    complete=lambda:call('task.complete',account_id='precision',task_id=task['id'],outcome_evidence=outcome['outcome_evidence'])
    if rounded:
     denied(complete,'outcome');stopped=browser.stop();assert stopped['state']=='completed';call('task.cancel',account_id='precision',task_id=task['id']);checks['rounded_task_outcome_refused']=True
    else:assert complete()['state']=='completed';checks['exact_task_outcome_completes']=True
   finally:
    current=call('task.get',account_id='precision',task_id=task['id'])
    if current['state'] not in ['completed','failed','canceled']:call('task.cancel',account_id='precision',task_id=task['id'])
  report.update(status='passed',good_version=good['id'],bad_version=bad['id'])
 finally:
  if process and process.poll() is None:process.terminate();process.wait(45)
  fixture.shutdown();fixture.server_close();thread.join(5);log.close();report['race_detector_reported_errors']='DATA RACE' in (state/'service.log').read_text()
  if report['status']!='passed':report['status']='failed'
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  args.output.write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed' and not report['race_detector_reported_errors'];print(json.dumps({'status':'passed','checks':len(checks),'fresh_cases':len(cases)}))
if __name__=='__main__':main()
