#!/usr/bin/env python3
"""Real signed Cua Keyvault status over a private daemon; never initializes a vault.
Ready/locked transitions are unit contracts until local owner setup is available.
"""
import datetime, hashlib, json, os, pathlib, socket, subprocess, time, uuid
from client import ROOT, call


def main():
 os.umask(0o077)
 home=ROOT/'work'/('kv-'+uuid.uuid4().hex[:8]);home.mkdir(mode=0o700)
 state=home/'product';state.mkdir(mode=0o700)
 cua=pathlib.Path(os.environ['WORKFLOW_KEYVAULT_CUA']).resolve()
 binary=ROOT/'work/workflow-keyvault'
 subprocess.run(['/usr/bin/codesign','--verify','--strict',str(cua)],check=True,capture_output=True)
 daemon_env={k:v for k,v in os.environ.items() if not k.startswith('CUA_')}
 relative=str(home.relative_to(ROOT));daemon_env.update(CUA_HOME=relative,CUA_TELEMETRY='0',CUA_SPACES_CLI=str(cua))
 files=['.state/state.json','.state/owner.token','work/workflow']
 baseline={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in files}
 main_pid=subprocess.check_output(['/usr/sbin/lsof','-tiTCP:7317','-sTCP:LISTEN'],text=True).strip()
 main_birth=subprocess.check_output(['ps','-p',main_pid,'-o','lstart='],text=True).strip()
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']}
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','scope':'Real signed Cua Spaces 0.13.1 bundled CLI 0.7.0 and a private empty daemon; no setup, unlock, password import or site login.','checks':{},'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest()};checks=report['checks']
 daemon=service=None;dlog=(home/'daemon.log').open('w');slog=(state/'service.log').open('w')
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 url=f'http://127.0.0.1:{port}';os.environ['WORKFLOW_URL']=url
 def direct_status():
  r=subprocess.run([str(cua),'--json','keyvault','status'],capture_output=True,text=True,env=daemon_env,timeout=10)
  if r.returncode:raise RuntimeError('private Keyvault not ready')
  return json.loads(r.stdout)
 def start_service(provider=True):
  nonlocal service
  args=[str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')]
  if provider:args+=['--keyvault-cua',str(cua),'--keyvault-home',str(home)]
  service=subprocess.Popen(args,stdout=slog,stderr=slog)
  for _ in range(100):
   try:
    os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except (OSError,RuntimeError):
    assert service.poll() is None;time.sleep(.1)
  raise RuntimeError('private service not ready')
 def reject(op,**args):
  try:call(op,**args)
  except RuntimeError as error:return str(error)
  raise AssertionError('Unexpected acceptance: '+op)
 def check(r):
  assert r['status']=='observed' and r['reason']=='vault_uninitialized'
  assert r['initialized'] is False and r['unlocked'] is False and r['disabled'] is False
  assert r['server_verified'] and r['caller_first_party'] and r['version']=='0.7.0'
  assert not r['requests_ready'] and not r['login_integrated']
 try:
  # The short relative socket avoids the native AF_UNIX staging-path limit;
  # CUA_HOME still resolves to this 0700 workspace directory under the real home.
  daemon=subprocess.Popen([str(cua),'--state-dir',str(home/'sandboxes'),'daemon','start','--foreground','--socket',relative+'/cua.sock','--loopback','off'],env=daemon_env,stdout=dlog,stderr=dlog)
  for _ in range(100):
   try:raw=direct_status();break
   except (RuntimeError,subprocess.TimeoutExpired):
    assert daemon.poll() is None;time.sleep(.1)
  else:raise RuntimeError('private provider not ready')
  assert raw['server_verified'] and raw['caller_first_party'] and not raw['initialized'] and raw['items']==0 and raw['pending']==0
  checks['real_signed_empty_provider']=True
  start_service();r=call('keyvault.check');check(r);report['readiness']=r;checks['api_readiness']=True
  assert not any(k in r for k in ['caller_display','items','pending','features','unlock_protectors']) and str(ROOT) not in json.dumps(r)
  checks['private_metadata_withheld']=True
  owner=os.environ['WORKFLOW_TOKEN'];reader=call('principal.token.create',principal='reader',expires_in_seconds=3600)['token']
  os.environ['WORKFLOW_TOKEN']=reader;assert call('capabilities')['keyvault']['configured']
  assert 'owner required' in reject('keyvault.check');os.environ['WORKFLOW_TOKEN']=owner;checks['authenticated_reader_refused']=True
  for args in [{'prompt':True},{'home':'other'},{'account_id':'other'}]:assert 'takes no arguments' in reject('keyvault.check',**args)
  checks['caller_overrides_refused']=True
  cli=subprocess.run([str(binary),'call','--url',url,'keyvault.check'],input='{}',capture_output=True,text=True,check=True,timeout=15);check(json.loads(cli.stdout));checks['cli']=True
  req={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'keyvault_check','arguments':{}}}
  mcp=subprocess.run([str(binary),'mcp','--url',url],input=json.dumps(req)+'\n',capture_output=True,text=True,check=True,timeout=15)
  result=json.loads(mcp.stdout)['result'];assert not result.get('isError');check(json.loads(result['content'][0]['text']));checks['mcp']=True
  service.terminate();service.wait(45);start_service();check(call('keyvault.check'));checks['restart_requeries']=True
  raw_after=direct_status();assert not raw_after['initialized'] and raw_after['items']==0 and raw_after['pending']==0
  assert not json.loads((state/'state.json').read_text()).get('captures');checks['no_vault_or_capture_created']=True
  subprocess.run([str(cua),'--daemon',str(home/'cua.sock'),'daemon','stop'],env=daemon_env,capture_output=True,check=True,timeout=15);daemon.wait(15)
  absent=call('keyvault.check');assert absent['status']=='unavailable' and absent['initialized'] is None and absent['unlocked'] is None and not absent['requests_ready'];checks['stopped_provider_remains_unknown']=True
  assert not (home/'keyvault.sock').exists() or daemon.poll() is not None
  checks['no_provider_restart']=True
  service.terminate();service.wait(45);start_service(provider=False)
  assert call('keyvault.check')['status']=='unconfigured';checks['unconfigured_distinct']=True
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/keyvault-browser.json')],check=True)
  checks['browser_go_regression']=True;report['status']='passed'
 finally:
  if service and service.poll() is None:service.terminate();service.wait(45)
  if daemon and daemon.poll() is None:daemon.terminate();daemon.wait(20)
  dlog.close();slog.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  checks['private_processes_exited']=(not service or service.poll() is not None) and (not daemon or daemon.poll() is not None)
  checks['main_preserved']=all(hashlib.sha256((ROOT/f).read_bytes()).hexdigest()==h for f,h in baseline.items()) and subprocess.check_output(['ps','-p',main_pid,'-o','lstart='],text=True).strip()==main_birth
  if not all(checks.values()):report['status']='failed'
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();(ROOT/'outputs/keyvault-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed'
 print(json.dumps({'status':report['status'],'checks':len(checks)}))

if __name__=='__main__':main()
