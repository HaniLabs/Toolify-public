#!/usr/bin/env python3
"""Private controlled bearer provider, Cua outcomes, Go execution and key recovery.
Uses generated fixture keys, never a real provider account or a secret in output.
"""
import argparse,base64,hashlib,importlib.util,json,os,pathlib,secrets,socket,subprocess,threading,time,uuid
from http.server import ThreadingHTTPServer
from urllib.parse import urlparse
from client import call,ROOT
from socks_fixture import SocksFixture
from verify_fixture import Browser,wait_job

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--binary',type=pathlib.Path,default=ROOT/'work/workflow-credentials');parser.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/bearer-credential-checks.json');parser.add_argument('--nested-identity',action='store_true');parser.add_argument('--rotate-storage',action='store_true');parser.add_argument('--socks-proxy',action='store_true');args=parser.parse_args()
 spec=importlib.util.spec_from_file_location('bearer_fixture',ROOT/'examples/catalog/server.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 first_key=secrets.token_urlsafe(32);second_key=secrets.token_urlsafe(32);wrong_key=secrets.token_urlsafe(32);keys={first_key:'fixture-alice',second_key:'fixture-alice',wrong_key:'fixture-bob'};key_lock=threading.Lock();requests=[];identity_shape={'mode':'valid'}
 class Handler(module.Handler):
  def log_message(self,*args):pass
  def do_GET(self):
   parsed=urlparse(self.path)
   if parsed.path.startswith('/bearer/'):
    with key_lock:identity=keys.get(self.headers.get('Authorization','').removeprefix('Bearer '))
    requests.append({'path':parsed.path,'identity':identity,'cookie_present':bool(self.headers.get('Cookie'))})
    if not identity:self.send_error(401);return
    if parsed.path=='/bearer/identity':
     with key_lock:shape=identity_shape['mode']
     body=json.dumps({'identity':'decoy','data':{'subject':identity}} if args.nested_identity else {'identity':identity}).encode()
     if args.nested_identity and shape=='wrong':body=json.dumps({'identity':identity,'data':{'subject':'wrong-account'}}).encode()
     if args.nested_identity and shape=='missing':body=json.dumps({'identity':identity}).encode()
     if args.nested_identity and shape=='duplicate':body=b'{"data":{"subject":"wrong-account","subject":"'+identity.encode()+b'"}}'
     self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body);return
    if parsed.path=='/bearer/catalog':self.path='/api/catalog?'+parsed.query
   super().do_GET()
 fixture=ThreadingHTTPServer(('127.0.0.1',0),Handler);threading.Thread(target=fixture.serve_forever,daemon=True).start();origin=f'http://127.0.0.1:{fixture.server_port}'
 proxy=SocksFixture(targets=[('127.0.0.1',fixture.server_port)]) if args.socks_proxy else None
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 scratch=ROOT/'work'/('credentials-'+uuid.uuid4().hex[:10]);scratch.mkdir(mode=0o700);state=scratch/'state';state.mkdir(mode=0o700);agent_token=secrets.token_hex(32)
 (state/'principals.json').write_text(json.dumps({agent_token:'agent'}));os.chmod(state/'principals.json',0o600)
 endpoint=f'http://127.0.0.1:{port}';log=(scratch/'service.log').open('w');process=None;browser=None
 previous={key:os.environ.get(key) for key in ('WORKFLOW_URL','WORKFLOW_TOKEN')}
 def start():
  nonlocal process
  process=subprocess.Popen([str(args.binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
  for _ in range(100):
   if process.poll() is not None:raise RuntimeError('Private service exited')
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:time.sleep(.1)
  raise RuntimeError('Private service unavailable')
 def agent(op,**kw):
  owner=os.environ['WORKFLOW_TOKEN'];os.environ['WORKFLOW_TOKEN']=agent_token
  try:return call(op,**kw)
  finally:os.environ['WORKFLOW_TOKEN']=owner
 def refused(fn,phrase):
  try:fn()
  except RuntimeError as err:assert phrase in str(err);return True
  raise AssertionError('Expected refusal: '+phrase)
 def import_key(key,expect=True,revision=None,account="a"):
  if revision is None:revision=call('account.get',account_id=account)['account']['revision']
  path=scratch/'import.key';path.write_text(key+'\n');os.chmod(path,0o600)
  try:
   result=subprocess.run([str(args.binary),'credential-import','--state',str(state),'--url',endpoint,'--account',account,'--secret-file',str(path),'--expected-revision',str(revision),'--expires-in','3600'],capture_output=True,text=True)
   assert all(secret not in result.stdout+result.stderr for secret in (first_key,second_key,wrong_key))
   if expect:assert result.returncode==0,result.stderr;return json.loads(result.stdout)
   assert result.returncode!=0;return result.stderr
  finally:path.unlink()
 try:
  os.environ['WORKFLOW_URL']=endpoint;start()
  call('environment.put',id='env',kind='browser',profile='bearer-'+uuid.uuid4().hex[:10],origins=[origin],capture_screenshots=args.rotate_storage,http_rules=[{'id':'catalog.lookup','url':origin+'/bearer/catalog','method':'GET','network':'loopback','auth':True,'read_only':True,'query':{'q':{'required':True,'max_bytes':200}},'max_calls':1,'max_response_bytes':65536}],**({'http_proxy':proxy.route()} if proxy else {}))
  call('account.put',id='a',environment_id='env',credential_mode='bearer',**({'bearer_identity_claim':['data','subject']} if args.nested_identity else {}),identity_url=origin+'/bearer/identity',expected_identity='fixture-alice',principals=['agent'],grants={'agent':['workflow.run','workflow.resolve','job.get','job.takeover','job.continue']},http_operations={'agent':['catalog.lookup']})
  rejected=refused(lambda:agent('account.credential.status',account_id='a'),'not granted')
  imported=import_key(first_key);first_ref=imported['reference'];assert imported['state']=='stored'
  call('environment.put',id='env-b',kind='browser',profile='bearer-b-'+uuid.uuid4().hex[:10],origins=[origin])
  call('account.put',id='b',environment_id='env-b',credential_mode='bearer',**({'bearer_identity_claim':['data','subject']} if args.nested_identity else {}),identity_url=origin+'/bearer/identity',expected_identity='fixture-bob',principals=[])
  second_account=import_key(wrong_key,account='b');assert second_account['reference']['identity']=='fixture-bob'
  assert refused(lambda:agent('account.get',account_id='b'),'account access denied')
  assert 'wrong bearer account identity' in import_key(wrong_key,False)
  assert call('account.credential.status',account_id='a')['reference']==first_ref
  browser=Browser('a');discovery=browser.run;browser.action('browser_navigate',url=origin+'/private');browser.click('Sign in as fixture-alice');observed=browser.search('blue');browser.stop();browser=None
  source=(ROOT/'examples/brokercatalog/workflow.go').read_text().replace('payload, _ :=','if os.Getenv("WORKFLOW_SESSION_JSON") != "" || os.Getenv("WORKFLOW_BEARER") != "" { return fmt.Errorf("credential leaked into workflow environment") }\n if input.Query == "__wait__" { time.Sleep(10*time.Second) }\n payload, _ :=')
  version=call('workflow.create',account_id='a',name='bearer-catalog',mode='http',transport='broker',operations=['catalog.lookup'],requires_auth=True,read_only=True,timeout_seconds=15,cpu_seconds=1,allowed_origins=[origin],evidence=[observed['outcome_evidence']],source=source)
  version=call('workflow.build',account_id='a',version_id=version['id'])
  browser=Browser('a');fresh_run=browser.run;browser.action('browser_navigate',url=origin+'/private');browser.click('Sign in as fixture-alice');cases=[browser.search(q) for q in ['green','red','absent']];browser.stop();browser=None
  version=call('workflow.validate',account_id='a',version_id=version['id'],cases=cases);assert version['validated']
  release=call('workflow.promote',account_id='a',version_id=version['id'],expected_revision=0)
  ordinary=wait_job('a',agent('workflow.run',account_id='a',workflow_name='bearer-catalog',input={'query':'green'}));assert ordinary['state']=='completed' and ordinary['result']['output']==cases[0]['expected']
  if args.nested_identity:
   assert call('account.get',account_id='a')['account']['bearer_identity_claim']==['data','subject']
   assert refused(lambda:call('account.put',id='a',environment_id='env',credential_mode='bearer',identity_url=origin+'/bearer/identity',expected_identity='fixture-alice',bearer_identity_claim=['identity']),'immutable')
   for shape in ['wrong','missing','duplicate']:
    count_before=sum(r['path']=='/bearer/catalog' for r in requests)
    with key_lock:identity_shape['mode']=shape
    rejected_job=wait_job('a',agent('workflow.run',account_id='a',workflow_name='bearer-catalog',input={'query':'green'}))
    assert rejected_job['state']=='needs-sign-in'
    assert sum(r['path']=='/bearer/catalog' for r in requests)==count_before
    call('job.cancel',account_id='a',job_id=rejected_job['id'])
   with key_lock:identity_shape['mode']='valid'
  active=agent('workflow.run',account_id='a',workflow_name='bearer-catalog',input={'query':'__wait__'})
  assert 'idle account' in import_key(second_key,False)
  call('job.cancel',account_id='a',job_id=active['id'])
  for _ in range(100):
   if call('job.get',account_id='a',job_id=active['id'])['state']=='canceled':break
   time.sleep(.05)
  with key_lock:del keys[first_key]
  expired=wait_job('a',agent('workflow.run',account_id='a',workflow_name='bearer-catalog',input={'query':'red'}));assert expired['state']=='needs-sign-in',expired
  takeover=agent('job.takeover',account_id='a',job_id=expired['id']);assert takeover['credential_mode']=='bearer' and 'run_id' not in takeover
  assert 'wrong bearer account identity' in import_key(wrong_key,False)
  replacement=import_key(second_key);assert replacement['account_revision']==imported['account_revision']+1
  assert 'current expected_revision' in import_key(second_key,False,imported['account_revision'])
  console_config=scratch/'console.json';console_config.write_text(json.dumps({'URL':endpoint,'State':str(state),'Account':'a','Job':expired['id']}))
  console_helper=scratch/'verify-console'
  subprocess.run([str(ROOT/'work/tools/go/bin/go'),'build','-o',str(console_helper),'./scripts/verify_credential_console'],cwd=ROOT,env=dict(os.environ,GOMODCACHE=str(ROOT/'work/go-mod-cache')),check=True)
  subprocess.run([str(console_helper),str(console_config)],cwd=ROOT,check=True)
  resumed=call('job.get',account_id='a',job_id=expired['id']);assert resumed['state']=='completed' and resumed['id']==expired['id'] and resumed['result']['output']==cases[1]['expected']
  print('Three fresh Cua outcomes, broker credential separation and same-job key replacement passed',flush=True)
  storage_rotation=None
  if args.rotate_storage:
   assert refused(lambda:agent('storage.key.status'),'owner required')
   key_status=call('storage.key.status');assert key_status['active_key_id']=='legacy'
   busy=subprocess.run([str(args.binary),'storage-key-rotate','--state',str(state),'--expected-key-id','legacy'],capture_output=True,text=True)
   assert busy.returncode!=0 and 'already owned' in busy.stderr
   screenshot=call('evidence.search',account_id='a',run_id=fresh_run,kind='ui.screenshot',limit=1)['events'][0]
   screenshot_ref=fresh_run+'/'+screenshot['id'];before_image=call('evidence.artifact',account_id='a',event_ref=screenshot_ref)
  process.terminate();process.wait(timeout=45)
  if args.rotate_storage:
   journal_before=(state/'evidence/events.jsonl').read_bytes()
   rotated=subprocess.run([str(args.binary),'storage-key-rotate','--state',str(state),'--expected-key-id',key_status['active_key_id']],capture_output=True,text=True,check=True)
   storage_rotation=json.loads(rotated.stdout);assert not storage_rotation['rotation_pending'] and storage_rotation['retained_keys']==1 and storage_rotation['verified_artifacts']>10
   assert (state/'evidence/events.jsonl').read_bytes()==journal_before
   assert not (state/'evidence/key').exists()
   stale=subprocess.run([str(args.binary),'storage-key-rotate','--state',str(state),'--expected-key-id','legacy'],capture_output=True,text=True)
   assert stale.returncode!=0 and 'generation changed' in stale.stderr
  start()
  if args.rotate_storage:
   after_image=call('evidence.artifact',account_id='a',event_ref=screenshot_ref);assert after_image==before_image
   storage_rotation['preserved_screenshot_sha256']=hashlib.sha256(base64.b64decode(after_image['data'])).hexdigest()
   assert call('storage.key.status')['active_key_id']==storage_rotation['active_key_id']
   assert call('account.credential.status',account_id='b')['reference']==second_account['reference']
   print('Offline storage key rotation preserved Cua pixels, evidence references and both account credentials',flush=True)
  assert call('account.credential.status',account_id='a')['reference']==replacement['reference']
  if args.nested_identity:assert call('account.get',account_id='a')['account']['bearer_identity_claim']==['data','subject']
  mcp_request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'workflow_run','arguments':{'account_id':'a','workflow_name':'bearer-catalog','input':{'query':'absent'}}}}
  env=dict(os.environ,WORKFLOW_TOKEN=agent_token)
  response=json.loads(subprocess.run([str(args.binary),'mcp','--state',str(state),'--url',endpoint],input=json.dumps(mcp_request)+'\n',capture_output=True,text=True,check=True,env=env).stdout)['result'];assert not response.get('isError'),response
  mcp_job=wait_job('a',json.loads(response['content'][0]['text']));assert mcp_job['state']=='completed' and mcp_job['result']['output']==cases[2]['expected']
  for path in state.rglob('*'):
   if path.is_file():assert all(key.encode() not in path.read_bytes() for key in (first_key,second_key,wrong_key)),str(path)
  call('account.session.clear',account_id='b')
  call('account.session.clear',account_id='a');assert call('account.credential.status',account_id='a')['state']=='absent'
  cleared=wait_job('a',agent('workflow.run',account_id='a',workflow_name='bearer-catalog',input={'query':'green'}));assert cleared['state']=='needs-sign-in'
  call('job.cancel',account_id='a',job_id=cleared['id'])
  process.terminate();process.wait(timeout=45)
  assert all(not r['cookie_present'] for r in requests)
  for path in state.rglob('*'):
   if path.is_file():assert all(key.encode() not in path.read_bytes() for key in (first_key,second_key,wrong_key)),str(path)
  assert 'DATA RACE' not in (scratch/'service.log').read_text()
  report={'status':'passed','scope':'controlled bearer provider on loopback; real production provider credentials not available','private_state':str(state),'discovery_run':discovery,'fresh_validation_run':fresh_run,'version':version,'release':release,'owner_cli_import':imported,'replacement':replacement,'delegated_credential_access_refused':rejected,'second_account_identity_verified':second_account['reference']['identity'],'second_account_access_refused':True,'wrong_identity_refused':True,'stale_revision_refused':True,'active_rotation_refused':True,'normal_job':ordinary,'expired_job':expired,'takeover':takeover,'same_job_resumed':resumed,'console_recovery_verified':True,'console_screenshot':'bearer-credential-recovery.png','mcp_job_after_restart':mcp_job,'clear_removed_execution_authority':True,'plaintext_secret_scan_passed':True,'fixture_requests':requests,'race_detector_reported_errors':False}
  report['binary_sha256']=hashlib.sha256(args.binary.read_bytes()).hexdigest()
  if args.nested_identity:report['bearer_identity_claim']={'path':['data','subject'],'import_and_runtime_verified':True,'wrong_missing_duplicate_refused_before_operation':True,'immutable_and_preserved_across_restart':True,'top_level_decoy_not_used':True}
  if storage_rotation is not None:report['storage_key_rotation']=storage_rotation
  if proxy:
   for run in [*version['validation'],ordinary['result'],resumed['result'],mcp_job['result']]:
    connection=run['broker']['events'][0]['connection'];assert connection['route']=='socks5' and connection['proxy_address']==proxy.address and connection['remote_address']==proxy.address
   report['proxy']={'configuration':proxy.route(),'connections':proxy.snapshot(),'identity_and_workflow_route_verified':True,'browser_routing':'unchanged Cua-managed routing; http_proxy configures only Go HTTP'}
  encoded=json.dumps(report,indent=2);assert all(key not in encoded for key in (first_key,second_key,wrong_key));args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(encoded);print(json.dumps({'report':str(args.output),'fresh_cases':3,'status':'passed'},indent=2))
 finally:
  if browser is not None:
   try:browser.stop()
   except Exception:pass
  if process is not None and process.poll() is None:
   process.terminate()
   try:process.wait(timeout=45)
   except subprocess.TimeoutExpired:process.kill();process.wait()
  fixture.shutdown();fixture.server_close();log.close()
  if proxy:proxy.close()
  for key,value in previous.items():
   if value is None:os.environ.pop(key,None)
   else:os.environ[key]=value
if __name__=='__main__':main()
