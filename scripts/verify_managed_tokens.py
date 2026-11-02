#!/usr/bin/env python3
"""Private CLI issuance, authenticated Cua/Go runs, dynamic revocation and restart."""
import json,os,socket,subprocess,time,uuid,urllib.request,urllib.error
from client import ROOT

def main():
 state=ROOT/'work'/('managed-tokens-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 url=f'http://127.0.0.1:{port}';binary=ROOT/'work/workflow-tokens';log=(state/'service.log').open('w');process=None;owner=None
 report={'status':'incomplete','state_directory':str(state),'scope':'local-service credentials; controlled authenticated catalog, not provider-vault integration'}
 def request(token,op,**args):
  req=urllib.request.Request(url+'/v1/call',data=json.dumps({'operation':op,'arguments':args}).encode(),headers={'Content-Type':'application/json','Authorization':'Bearer '+token})
  try:
   with urllib.request.urlopen(req,timeout=125) as response:return response.status,json.load(response)['result']
  except urllib.error.HTTPError as e:return e.code,json.loads(e.read())
 def call(op,**args):
  status,result=request(owner,op,**args);assert status==200,(op,status,result);return result
 def start():
  nonlocal process,owner
  process=subprocess.Popen([str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
  for _ in range(100):
   try:
    owner=(state/'owner.token').read_text().strip()
    if request(owner,'capabilities')[0]==200:return
   except (OSError,urllib.error.URLError):pass
   if process.poll() is not None:raise RuntimeError('Service exited')
   time.sleep(.1)
  raise RuntimeError('Service startup timeout')
 def issue(name,lifetime=600):
  path=state/(name+'.token');env=dict(os.environ,WORKFLOW_TOKEN=owner)
  result=subprocess.run([str(binary),'token-create','--url',url,'--principal','fixture-agent','--label',name,'--expires-in',str(lifetime),'--out',str(path)],env=env,capture_output=True,text=True,check=True)
  metadata=json.loads(result.stdout);token=path.read_text().strip();assert len(token)==101 and token not in result.stdout and token not in result.stderr and path.stat().st_mode&0o777==0o600
  return token,metadata,path
 def run(token,account,version,query):
  status,job=request(token,'workflow.run',account_id=account,version_id=version,input={'query':query});assert status==200,(status,job)
  for _ in range(200):
   status,job=request(token,'job.get',account_id=account,job_id=job['id']);assert status==200
   if job['state'] not in ('queued','running'):break
   time.sleep(.1)
  assert job['state']=='completed',job
  return job
 try:
  start();first,first_meta,first_path=issue('console-runner');second,second_meta,_=issue('second-runner');short,short_meta,_=issue('short-lived',1)
  assert request(first,'account.list')[1]['items']==[]
  assert request(first,'principal.token.list')[0]==422
  deadline=time.monotonic()+3
  while time.monotonic()<deadline and request(short,'capabilities')[0]==200:time.sleep(.1)
  assert request(short,'capabilities')[0]==401
  env=dict(os.environ,WORKFLOW_URL=url,WORKFLOW_TOKEN=owner,GOMODCACHE=str(ROOT/'work/go-mod-cache'))
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--auth','--broker','--output',str(ROOT/'outputs/managed-tokens-http-regression.json')],env=env,check=True)
  regression=json.loads((ROOT/'outputs/managed-tokens-http-regression.json').read_text());account=regression['account_id'];version=regression['version']['id']
  assert request(first,'workflow.run',account_id=account,version_id=version,input={'query':'green'})[0]==422
  call('account.access',account_id=account,principals=['fixture-agent'],grants={'fixture-agent':['account.get','task.list','workflow.list','job.list','workflow.run','job.get']},http_operations={'fixture-agent':['catalog.lookup']})
  normal=run(first,account,version,'green');assert normal['result']['output']==regression['execution']['result']['output']
  call('account.create',id='owner-only',origins=['http://127.0.0.1:7320']);assert request(first,'account.get',account_id='owner-only')[0]==422
  ready=state/'console-ready.json';ready.write_text(json.dumps({'url':url,'state':str(state),'token_file':str(first_path),'token_id':first_meta['id'],'account':account}));ready.chmod(0o600)
  subprocess.run([str(ROOT/'work/tools/go/bin/go'),'run','./scripts/verify_token_console',str(ready)],env=env,check=True)
  assert request(first,'capabilities')[0]==401
  assert request(second,'account.get',account_id=account)[0]==200
  process.terminate();process.wait(timeout=30);start()
  assert request(first,'capabilities')[0]==401 and request(short,'capabilities')[0]==401
  after=run(second,account,version,'red');expected=next(c['expected'] for c in regression['version']['validation'] if c['input']=={'query':'red'});assert after['result']['output']==expected
  metadata=call('principal.token.list',limit=100);encoded=json.dumps(metadata);persisted=(state/'state.json').read_text();audit=(state/'audit.jsonl').read_text()
  for secret in [first,second,short]:assert secret not in encoded and secret not in persisted and secret not in audit and secret.split('_')[2] not in persisted
  assert 'digest' not in encoded
  mcp=subprocess.run([str(binary),'mcp','--url',url],input=json.dumps({'jsonrpc':'2.0','id':1,'method':'tools/list'})+'\n',capture_output=True,text=True,env=dict(env,WORKFLOW_TOKEN=owner),check=True);tools=json.loads(mcp.stdout)['result']['tools'];assert len(tools)==53 and any(t['name']=='principal_token_create' for t in tools)
  report.update(status='passed',token_ids=[first_meta['id'],second_meta['id'],short_meta['id']],no_issuance_grants=True,scoped_account_isolation=True,expired_token_refused=True,revoked_token_refused=True,other_token_preserved=True,restart_preserves_retirement=True,plaintext_absent_from_state_and_audit=True,metadata_omits_digest=True,console_revocation_lock=True,tool_count=53,managed_jobs=[normal,after])
 finally:
  if process and process.poll() is None:process.terminate();process.wait(timeout=30)
  log.close();(ROOT/'outputs/managed-tokens-verification.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'report':'outputs/managed-tokens-verification.json'}))
if __name__=='__main__':main()
