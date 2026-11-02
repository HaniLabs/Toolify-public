#!/usr/bin/env python3
"""Private-service owner rotation, real Cua continuity and restart verification.
Secrets are read/written privately and never printed or saved in the report.
"""
import datetime,hashlib,json,os,pathlib,secrets,socket,subprocess,time,urllib.request,urllib.error,uuid
from client import ROOT,call
from verify_fixture import Browser

def main():
 state=ROOT/'work'/('owner-token-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 initial=secrets.token_hex(32);legacy=secrets.token_hex(32)
 (state/'owner.token').write_text(initial+'\n');(state/'owner.token').chmod(0o600)
 (state/'principals.json').write_text(json.dumps({legacy:'legacy-reader'}));(state/'principals.json').chmod(0o600)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';binary=str(ROOT/'work/workflow-owner-token');process=None;browser=None;log=(state/'service.log').open('w')
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 report={'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'private_state':str(state),'scope':'Live owner credential replacement on private macOS service; controlled Cua capture and existing broker Go regression','checks':{}}
 checks=report['checks']
 def start():
  nonlocal process
  process=subprocess.Popen([binary,'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
  os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip()
  for _ in range(100):
   try:call('capabilities');return
   except Exception:
    if process.poll() is not None:raise RuntimeError('private service exited')
    time.sleep(.1)
  raise RuntimeError('service not ready')
 def status(token,op='capabilities',args=None):
  req=urllib.request.Request(endpoint+'/v1/call',data=json.dumps({'operation':op,'arguments':args or {}}).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
  try:
   with urllib.request.urlopen(req,timeout=10) as r:return r.status
  except urllib.error.HTTPError as e:return e.code
 def cli(command,*args):
  return subprocess.run([binary,command,'--state',str(state),'--url',endpoint,*args],capture_output=True,text=True)
 try:
  start();old=os.environ['WORKFLOW_TOKEN'];assert old==initial
  first=cli('owner-token-status');assert first.returncode==0;metadata=json.loads(first.stdout);assert metadata['file_matches']
  managed=call('principal.token.create',principal='reader',expires_in_seconds=3600)['token']
  assert status(managed,'owner.token.status')==422 and status(legacy,'owner.token.rotate',{'expected_fingerprint':metadata['fingerprint']})==422
  checks['non_owner_refused']=True
  call('environment.put',id='browser',kind='browser',origins=['http://127.0.0.1:7320'])
  call('account.put',id='capture',environment_id='browser')
  browser=Browser('capture');run=browser.run;browser.navigate();before=browser.search('blue')
  rotation=cli('owner-token-rotate','--expected-fingerprint',metadata['fingerprint']);assert rotation.returncode==0,rotation.stderr
  receipt=json.loads(rotation.stdout);new=(state/'owner.token').read_text().strip();assert new!=old and new.startswith('wfo_') and receipt['rotated'] and receipt['file_matches']
  assert old not in rotation.stdout and new not in rotation.stdout and new not in rotation.stderr
  assert status(old)==401 and status(new)==200 and status(managed)==200 and status(legacy)==200
  checks['cli_rotates_without_secret_output']=True;checks['old_refused_new_and_other_tokens_work']=True
  stale=cli('owner-token-status');assert stale.returncode!=0 # stale environment token
  os.environ['WORKFLOW_TOKEN']=new
  stale=cli('owner-token-rotate','--expected-fingerprint',metadata['fingerprint']);assert stale.returncode!=0 and (state/'owner.token').read_text().strip()==new
  checks['stale_fingerprint_and_stale_client_refused']=True
  after=browser.search('red');assert before['expected']!=after['expected'];ended=browser.stop();browser=None
  assert ended['state']=='completed' and not ended.get('cleanup_error');checks['same_cua_capture_continued']=True;report['capture_run']=run
  req={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'owner_token_status','arguments':{}}}
  mcp=subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(req)+'\n',capture_output=True,text=True,check=True)
  result=json.loads(mcp.stdout)['result'];assert not result.get('isError');current=json.loads(result['content'][0]['text']);assert current['fingerprint']==receipt['fingerprint'];checks['mcp_status']=True
  # Discard the entire response. Observe only the authoritative file commit,
  # then kill the idle coordinator to exercise restart after a lost receipt.
  body=json.dumps({'operation':'owner.token.rotate','arguments':{'expected_fingerprint':current['fingerprint']}}).encode()
  wire=(f'POST /v1/call HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {new}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode()+body
  sock=socket.create_connection(('127.0.0.1',port));sock.sendall(wire)
  for _ in range(100):
   newest=(state/'owner.token').read_text().strip()
   if newest!=new:break
   time.sleep(.02)
  else:raise AssertionError('rotation did not commit')
  sock.close();process.kill();process.wait(timeout=10);start()
  assert status(new)==401 and status(newest)==200 and status(managed)==200
  latest=call('owner.token.status');assert latest['fingerprint']==hashlib.sha256(newest.encode()).hexdigest() and latest['file_matches']
  assert (state/'owner.token').stat().st_mode&0o777==0o600
  checks['discarded_response_and_coordinator_death_recovered']=True
  checks['private_mode_preserved']=True
  print('Live rotation, Cua continuity, MCP and lost-response restart passed; running browser/Go regression',flush=True)
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/owner-token-browser-regression.json')],check=True)
  checks['fresh_browser_go_regression']=True
  audit=(state/'audit.jsonl').read_text();assert all(token not in audit for token in [old,new,newest,managed,legacy]);assert '"phase":"started"' in audit
  checks['no_secrets_in_audit']=True
  report['fingerprints']=[metadata['fingerprint'],receipt['fingerprint'],latest['fingerprint']]
  report['status']='passed'
 finally:
  if browser:
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();browser.stop()
   except Exception as e:report['cleanup_error']=str(e)
  if process and process.poll() is None:process.terminate();process.wait(timeout=45)
  log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/owner-token-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report.get('status'),'checks':len(checks),'report':'outputs/owner-token-checks.json'}))
if __name__=='__main__':main()
