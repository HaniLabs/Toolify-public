#!/usr/bin/env python3
"""Public owner login refusal through an actual signed empty provider. No setup."""
import datetime,hashlib,json,os,pathlib,socket,subprocess,time,uuid
from client import ROOT,call

def main():
 os.umask(0o077)
 home=ROOT/'work'/('lp-'+uuid.uuid4().hex[:8]);home.mkdir(mode=0o700)
 state=home/'product';state.mkdir(mode=0o700)
 cua=pathlib.Path(os.environ['WORKFLOW_KEYVAULT_CUA']).resolve()
 for executable in [cua,cua.with_name('cua-spacesd')]:subprocess.run(['/usr/bin/codesign','--verify','--strict',str(executable)],capture_output=True,check=True)
 env={k:v for k,v in os.environ.items() if not k.startswith('CUA_')};relative=str(home.relative_to(ROOT));env.update(CUA_HOME=relative,CUA_TELEMETRY='0',CUA_SPACES_CLI=str(cua))
 buildenv=os.environ.copy();buildenv['GOMODCACHE']=str(ROOT/'work/go-mod-cache')
 binary=home/'workflow';console=home/'console'
 for output,pkg in [(binary,'./cmd/workflow'),(console,'./scripts/verify_site_login_console')]:subprocess.run([str(ROOT/'work/tools/go/bin/go'),'build','-o',str(output),pkg],cwd=ROOT,env=buildenv,check=True)
 baseline={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in ['.state/state.json','.state/owner.token','work/workflow']}
 pid=subprocess.check_output(['/usr/sbin/lsof','-tiTCP:7317','-sTCP:LISTEN'],text=True).strip();birth=subprocess.check_output(['ps','-p',pid,'-o','lstart='],text=True).strip()
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};daemon=service=None;dlog=(home/'daemon.log').open('w');slog=(home/'service.log').open('w')
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 url=f'http://127.0.0.1:{port}';os.environ['WORKFLOW_URL']=url
 checks={};report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','checks':checks,'scope':'Real local public owner login refusal and console on signed empty provider; no approved password delivery or initialized vault. Positive pending/fill and restart states are unit contracts.','binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest()}
 def reject(op,**args):
  try:call(op,**args)
  except RuntimeError as e:return str(e)
  raise AssertionError('Unexpected acceptance: '+op)
 def start():
  nonlocal service
  service=subprocess.Popen([str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--browser-spaces-cua',str(cua),'--browser-spaces-runtime',str(cua.with_name('cua-spacesd')),'--browser-spaces-home',str(home),'--keyvault-cua',str(cua),'--keyvault-home',str(home)],cwd=ROOT,stdout=slog,stderr=slog)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except (OSError,RuntimeError):assert service.poll() is None;time.sleep(.1)
  raise RuntimeError('private service unavailable')
 try:
  daemon=subprocess.Popen([str(cua),'--state-dir',str(home/'sandboxes'),'daemon','start','--foreground','--socket',relative+'/cua.sock','--loopback','off'],cwd=ROOT,env=env,stdout=dlog,stderr=dlog)
  for _ in range(100):
   if (home/'cua.sock').exists():break
   assert daemon.poll() is None;time.sleep(.1)
  start();assert call('capabilities')['site_login']['configured'];checks['configured_public_capability']=True
  call('environment.put',id='login-env',kind='browser',browser_runtime='spaces',profile='login-profile',origins=['http://127.0.0.1:7320'])
  call('account.put',id='login-account',environment_id='login-env',principals=['reader'],expected_identity='fixture-alice',identity_url='http://127.0.0.1:7320/api/whoami',sign_in_url='http://127.0.0.1:7320/private')
  run=call('capture.start',account_id='login-account')['run_id'];args={'account_id':'login-account','run_id':run};request=dict(args,expected_revision=1)
  assert call('auth.login.get',**args)['phase']=='none'
  assert 'not request-ready' in reject('auth.login.request',**request);assert call('auth.login.get',**args)['phase']=='none';checks['real_empty_provider_refuses_without_attempt']=True
  for extra in [{'url':'https://other.test'},{'request_id':'injected'},{'session':'foreign'}]:assert 'unsupported' in reject('auth.login.request',**request,**extra)
  assert 'revision' in reject('auth.login.request',**dict(request,expected_revision=2));checks['overrides_and_stale_revision_refused']=True
  owner=os.environ['WORKFLOW_TOKEN'];reader=call('principal.token.create',principal='reader',expires_in_seconds=3600)['token'];os.environ['WORKFLOW_TOKEN']=reader
  for op in ['auth.login.request','auth.login.continue','auth.login.get']:assert 'not granted' in reject(op,**request)
  os.environ['WORKFLOW_TOKEN']=owner;checks['delegated_principal_refused']=True
  cli=subprocess.run([str(binary),'call','--url',url,'auth.login.get'],input=json.dumps(args),capture_output=True,text=True,check=True,timeout=15);assert json.loads(cli.stdout)['phase']=='none';checks['cli_status']=True
  req={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'auth_login_get','arguments':args}}
  mcp=subprocess.run([str(binary),'mcp','--url',url],input=json.dumps(req)+'\n',capture_output=True,text=True,check=True,timeout=15);result=json.loads(mcp.stdout)['result'];assert not result.get('isError') and json.loads(result['content'][0]['text'])['phase']=='none';checks['mcp_status']=True
  assert not any(x in cli.stdout for x in ['request_id','target_id','tab_id',str(home)]);checks['private_binding_withheld']=True
  call('capture.action',**args,tool='get_browser_state',arguments={'snapshot_format':'semantic_v2'});assert call('capture.stop',**args)['state']=='completed';checks['refused_capture_remains_usable_and_closes']=True
  task=call('task.create',account_id='login-account',description='Check saved-password sign-in',expected={'login':'pending'},max_actions=20)
  task=call('task.start',account_id='login-account',task_id=task['id'])
  assert 'paused recovery' in reject('auth.login.request',account_id='login-account',run_id=task['run_id'],expected_revision=1);checks['running_task_refused']=True
  call('task.takeover',account_id='login-account',task_id=task['id'],reason='Owner checks saved-password sign-in')
  config=home/'console.json';config.write_text(json.dumps({'URL':url,'State':str(state),'Account':'login-account','Description':'Check saved-password sign-in'}))
  subprocess.run([str(console),str(config)],cwd=ROOT,check=True,timeout=120);checks['actual_cua_owner_console_refusal']=True
  assert call('auth.login.get',account_id='login-account',run_id=task['run_id'])['phase']=='none'
  call('task.cancel',account_id='login-account',task_id=task['id'])
  service.terminate();service.wait(45);start();assert call('auth.login.get',**args)['phase']=='none';checks['restart_preserves_no_dispatch_history']=True
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--auth','--browser-runtime','spaces','--output',str(ROOT/'outputs/site-login-product-auth-go.json')],cwd=ROOT,check=True,timeout=240);checks['three_fresh_spaces_auth_go_comparisons']=True
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/site-login-product-direct-go.json')],cwd=ROOT,check=True,timeout=180);checks['three_fresh_direct_go_comparisons']=True
  status=json.loads(subprocess.check_output([str(cua),'--json','keyvault','status'],cwd=ROOT,env=env,timeout=10));assert status['server_verified'] and not status['initialized'] and status['items']==status['pending']==0;checks['no_vault_setup_or_consent_request']=True
  report['status']='passed'
 finally:
  if service and service.poll() is None:service.terminate();service.wait(45)
  if daemon and daemon.poll() is None:daemon.terminate();daemon.wait(20)
  dlog.close();slog.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  checks['private_services_exited']=(service is not None and service.poll() is not None) and (daemon is not None and daemon.poll() is not None)
  checks['main_preserved']=all(hashlib.sha256((ROOT/f).read_bytes()).hexdigest()==h for f,h in baseline.items()) and subprocess.check_output(['ps','-p',pid,'-o','lstart='],text=True).strip()==birth
  if not all(checks.values()) or report['status']!='passed':report['status']='failed'
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();(ROOT/'outputs/site-login-product-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed';print(json.dumps({'status':report['status'],'checks':len(checks)}))

if __name__=='__main__':main()
