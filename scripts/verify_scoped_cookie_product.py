#!/usr/bin/env python3
"""Public scoped-cookie handoff, saved Go and recovery on a private local service.
Uses real fixture browser sign-in. No Keyvault initialization or password request.
"""
import datetime,hashlib,json,os,pathlib,socket,subprocess,time,uuid
from client import ROOT,call
from verify_fixture import Browser,wait_job

def main():
 os.umask(0o077)
 home=ROOT/'work'/('cp-'+uuid.uuid4().hex[:8]);home.mkdir(mode=0o700)
 state=home/'product';state.mkdir(mode=0o700)
 cua=pathlib.Path(os.environ['WORKFLOW_KEYVAULT_CUA']).resolve()
 for executable in [cua,cua.with_name('cua-spacesd')]:subprocess.run(['/usr/bin/codesign','--verify','--strict',str(executable)],capture_output=True,check=True)
 buildenv=dict(os.environ,GOMODCACHE=str(ROOT/'work/go-mod-cache'))
 binary=pathlib.Path(os.environ.get('WORKFLOW_TEST_BINARY',str(home/'workflow'))).resolve()
 if os.environ.get('WORKFLOW_TEST_BINARY'):assert binary.is_file()
 else:subprocess.run([str(ROOT/'work/tools/go/bin/go'),'build','-o',str(binary),'./cmd/workflow'],cwd=ROOT,env=buildenv,check=True)
 baseline={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in ['.state/state.json','.state/owner.token','work/workflow']}
 pid=subprocess.check_output(['/usr/sbin/lsof','-tiTCP:7317','-sTCP:LISTEN'],text=True).strip();birth=subprocess.check_output(['ps','-p',pid,'-o','lstart='],text=True).strip()
 env={k:v for k,v in os.environ.items() if not k.startswith('CUA_')};relative=str(home.relative_to(ROOT));env.update(CUA_HOME=relative,CUA_TELEMETRY='0',CUA_SPACES_CLI=str(cua))
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']}
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 url=f'http://127.0.0.1:{port}';os.environ['WORKFLOW_URL']=url
 daemon=service=browser=None;dlog=(home/'daemon.log').open('w');slog=(home/'service.log').open('w')
 checks={};report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','checks':checks,'scope':'Actual local Spaces browser fixture sign-in, public scoped-cookie handoff, saved Go, restart and same-job identity recovery; no production HTTPS account or approved Keyvault password delivery.','binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest()}
 def start():
  nonlocal service
  service=subprocess.Popen([str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--browser-spaces-cua',str(cua),'--browser-spaces-runtime',str(cua.with_name('cua-spacesd')),'--browser-spaces-home',str(home),'--keyvault-cua',str(cua),'--keyvault-home',str(home)],cwd=ROOT,stdout=slog,stderr=slog)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except (OSError,RuntimeError):assert service.poll() is None;time.sleep(.1)
  raise RuntimeError('private service unavailable')
 def reject(op,**args):
  try:call(op,**args)
  except RuntimeError as e:return str(e)
  raise AssertionError('Unexpected acceptance: '+op)
 try:
  daemon=subprocess.Popen([str(cua),'--state-dir',str(home/'sandboxes'),'daemon','start','--foreground','--socket',relative+'/cua.sock','--loopback','off'],cwd=ROOT,env=env,stdout=dlog,stderr=dlog)
  for _ in range(100):
   if (home/'cua.sock').exists():break
   assert daemon.poll() is None;time.sleep(.1)
  start()
  print('Running real public scoped-cookie discovery, fresh validation and sign-in recovery',flush=True)
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--scoped-cookie','--browser-runtime','spaces','--output',str(ROOT/'outputs/scoped-cookie-product-auth-go.json')],cwd=ROOT,check=True,timeout=300)
  recorded=json.loads((ROOT/'outputs/scoped-cookie-product-auth-go.json').read_text());account=recorded['account_id'];version=recorded['version']['id']
  checks['three_fresh_scoped_cookie_ui_go_comparisons']=len(recorded['version']['validation'])==3
  checks['expiry_wrong_identity_and_same_job_recovery']=recorded['recovery']['wrong_identity_rejected'] and recorded['recovery']['resumed_job']['state']=='completed'
  status=call('account.credential.status',account_id=account)
  assert status['credential_mode']=='scoped-cookie' and status['reference']['kind']=='scoped-cookie' and status['reference']['account_revision']==1 and status['state']=='stored';checks['protected_reference_bound_to_revision']=True
  cli=subprocess.check_output([str(binary),'call','--url',url,'account.credential.status'],input=json.dumps({'account_id':account}),text=True,timeout=15)
  assert json.loads(cli)['reference']==status['reference'] and '"value"' not in cli and '"cookie"' not in cli;checks['cli_metadata_without_cookie_values']=True
  req={'jsonrpc':'2.0','id':1,'method':'tools/list','params':{}}
  mcp=json.loads(subprocess.check_output([str(binary),'mcp','--url',url],input=json.dumps(req)+'\n',text=True,timeout=15))
  account_tool=next(t for t in mcp['result']['tools'] if t['name']=='account_put')
  assert 'scoped-cookie' in account_tool['inputSchema']['properties']['credential_mode']['enum'] and 'cookie_policy' in account_tool['inputSchema']['properties'];checks['mcp_schema_exposes_scoped_policy']=True
  service.terminate();service.wait(45);start()
  job=wait_job(account,call('workflow.run',account_id=account,version_id=version,input={'query':'blue'}));assert job['state']=='completed';checks['protected_handoff_survives_restart_and_reverifies']=True
  call('account.access',account_id=account,expected_revision=1,principals=['scoped-agent'],grants={'scoped-agent':['account.get','workflow.run','job.get']},http_operations={'scoped-agent':['catalog.lookup']})
  assert call('account.credential.status',account_id=account)['state']=='requires-new-handoff';checks['revision_change_invalidates_old_handoff']=True
  owner=os.environ['WORKFLOW_TOKEN'];reader=call('principal.token.create',principal='scoped-agent',expires_in_seconds=3600)['token'];os.environ['WORKFLOW_TOKEN']=reader
  job=wait_job(account,call('workflow.run',account_id=account,version_id=version,input={'query':'notebook'}));assert job['state']=='needs-sign-in';job_id=job['id']
  os.environ['WORKFLOW_TOKEN']=owner
  takeover=call('job.takeover',account_id=account,job_id=job_id);browser=Browser(account,takeover['run_id'])
  assert call('auth.login.get',account_id=account,run_id=browser.run)['available']
  assert 'not request-ready' in reject('auth.login.request',account_id=account,run_id=browser.run,expected_revision=2)
  assert call('auth.login.get',account_id=account,run_id=browser.run)['phase']=='none';checks['scoped_account_empty_keyvault_refusal_without_attempt']=True
  assert 'overrides' in reject('auth.handoff',account_id=account,run_id=browser.run,cookie='injected');checks['public_handoff_override_refused']=True
  browser.sign_in('fixture-bob');assert 'wrong active account' in reject('job.continue',account_id=account,job_id=job_id)
  browser.sign_in('fixture-alice');resumed=wait_job(account,call('job.continue',account_id=account,job_id=job_id));assert resumed['id']==job_id and resumed['state']=='completed';browser=None
  assert call('account.credential.status',account_id=account)['reference']['account_revision']==2;checks['new_revision_delegate_job_explicitly_recovers']=True
  call('account.revoke',account_id=account,expected_revision=2,principal='scoped-agent');os.environ['WORKFLOW_TOKEN']=reader
  assert reject('workflow.run',account_id=account,version_id=version,input={'query':'red'});os.environ['WORKFLOW_TOKEN']=owner;checks['delegate_revocation']=True
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/scoped-cookie-product-direct-go.json')],cwd=ROOT,check=True,timeout=180);checks['direct_browser_go_regression']=True
  provider=json.loads(subprocess.check_output([str(cua),'--json','keyvault','status'],cwd=ROOT,env=env,timeout=10));assert provider['server_verified'] and not provider['initialized'] and provider['items']==provider['pending']==0;checks['no_vault_setup_or_password_request']=True
  report['status']='passed'
 finally:
  if browser:
   try:browser.stop()
   except Exception:pass
  if service and service.poll() is None:service.terminate();service.wait(45)
  if daemon and daemon.poll() is None:daemon.terminate();daemon.wait(20)
  dlog.close();slog.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  checks['private_services_exited']=service is not None and service.poll() is not None and daemon is not None and daemon.poll() is not None
  checks['main_preserved']=all(hashlib.sha256((ROOT/f).read_bytes()).hexdigest()==h for f,h in baseline.items()) and subprocess.check_output(['ps','-p',pid,'-o','lstart='],text=True).strip()==birth
  if not all(checks.values()) or report['status']!='passed':report['status']='failed'
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();(ROOT/'outputs/scoped-cookie-product-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed';print(json.dumps({'status':report['status'],'checks':len(checks)}))

if __name__=='__main__':main()
