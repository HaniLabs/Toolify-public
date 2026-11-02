#!/usr/bin/env python3
"""Real scoped browser cookies into sandboxed Go; private fixture and direct-driver regression."""
import datetime, hashlib, json, os, pathlib, socket, subprocess, time, uuid
from client import ROOT, call

def main():
 os.umask(0o077)
 home=ROOT/'work'/('sc-'+uuid.uuid4().hex[:8]);home.mkdir(mode=0o700)
 runtime=home/'runtime';runtime.mkdir(mode=0o700)
 cua=pathlib.Path(os.environ['WORKFLOW_KEYVAULT_CUA']).resolve()
 for executable in [cua,cua.with_name('cua-spacesd')]:subprocess.run(['/usr/bin/codesign','--verify','--strict',str(executable)],check=True,capture_output=True)
 config=home/'config.json';config.write_text(json.dumps({'CLI':str(cua),'Runtime':str(cua.with_name('cua-spacesd')),'Home':str(home),'Root':str(runtime)}))
 binary=home/'verify-scoped-cookies'
 buildenv=os.environ.copy();buildenv['GOMODCACHE']=str(ROOT/'work/go-mod-cache')
 subprocess.run([str(ROOT/'work/tools/go/bin/go'),'build','-o',str(binary),'./scripts/verify_scoped_cookies'],cwd=ROOT,env=buildenv,check=True)
 product=home/'workflow';subprocess.run([str(ROOT/'work/tools/go/bin/go'),'build','-o',str(product),'./cmd/workflow'],cwd=ROOT,env=buildenv,check=True)
 env={k:v for k,v in os.environ.items() if not k.startswith('CUA_')};relative=str(home.relative_to(ROOT));env.update(CUA_HOME=relative,CUA_TELEMETRY='0',CUA_SPACES_CLI=str(cua))
 baseline={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in ['.state/state.json','.state/owner.token','work/workflow']}
 pid=subprocess.check_output(['/usr/sbin/lsof','-tiTCP:7317','-sTCP:LISTEN'],text=True).strip();birth=subprocess.check_output(['ps','-p',pid,'-o','lstart='],text=True).strip()
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','checks':{},'product_sha256':hashlib.sha256(product.read_bytes()).hexdigest()};checks=report['checks'];daemon=service=None;log=(home/'daemon.log').open('w');slog=(home/'service.log').open('w')
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']}
 def status():
  value=json.loads(subprocess.check_output([str(cua),'--json','keyvault','status'],cwd=ROOT,env=env,timeout=10))
  assert value['server_verified'] and value['caller_first_party'] and not value['initialized'] and value['items']==value['pending']==0
 try:
  daemon=subprocess.Popen([str(cua),'--state-dir',str(home/'sandboxes'),'daemon','start','--foreground','--socket',relative+'/cua.sock','--loopback','off'],cwd=ROOT,env=env,stdout=log,stderr=log)
  for _ in range(100):
   if (home/'cua.sock').exists():break
   assert daemon.poll() is None;time.sleep(.1)
  status();checks['empty_before']=True
  subprocess.run([str(binary),str(config),str(ROOT/'outputs/scoped-cookie-checks.json'),str(ROOT/'work/tools/go/bin/go')],cwd=ROOT,check=True,timeout=240)
  checks['real_scoped_browser_cookie_go_checks']=True
  status();checks['still_empty_no_requests_after']=True
  state=home/'product';state.mkdir(mode=0o700)
  with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
  os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
  service=subprocess.Popen([str(product),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],cwd=ROOT,stdout=slog,stderr=slog)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');break
   except (OSError,RuntimeError):assert service.poll() is None;time.sleep(.1)
  else:raise RuntimeError('private regression service unavailable')
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/scoped-cookie-browser.json')],cwd=ROOT,check=True,timeout=180)
  checks['three_fresh_direct_browser_go_comparisons']=True
  report['status']='passed'
 finally:
  if service and service.poll() is None:service.terminate();service.wait(45)
  if daemon and daemon.poll() is None:daemon.terminate();daemon.wait(20)
  log.close();slog.close();checks['private_daemon_exited']=daemon is not None and daemon.poll() is not None
  checks['private_service_exited']=service is not None and service.poll() is not None
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  checks['main_preserved']=all(hashlib.sha256((ROOT/f).read_bytes()).hexdigest()==h for f,h in baseline.items()) and subprocess.check_output(['ps','-p',pid,'-o','lstart='],text=True).strip()==birth
  if not all(checks.values()) or report['status']!='passed':report['status']='failed'
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();(ROOT/'outputs/scoped-cookie-runtime.json').write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed';print(json.dumps(report))

if __name__=='__main__':main()
