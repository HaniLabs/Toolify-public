#!/usr/bin/env python3
"""Actual coordinator kills with owned browsers and synthetic broker replies."""
import datetime,hashlib,json,os,pathlib,subprocess,time,uuid
from client import ROOT

def main():
 os.umask(0o077)
 home=ROOT/'work'/('lc-'+uuid.uuid4().hex[:8]);home.mkdir(mode=0o700)
 cua=pathlib.Path(os.environ['WORKFLOW_KEYVAULT_CUA']).resolve()
 for executable in [cua,cua.with_name('cua-spacesd')]:subprocess.run(['/usr/bin/codesign','--verify','--strict',str(executable)],capture_output=True,check=True)
 config=home/'config.json';config.write_text(json.dumps({'CLI':str(cua),'Runtime':str(cua.with_name('cua-spacesd')),'Home':str(home)}))
 binary=home/'service-tests';buildenv=os.environ.copy();buildenv['GOMODCACHE']=str(ROOT/'work/go-mod-cache')
 subprocess.run([str(ROOT/'work/tools/go/bin/go'),'test','-c','-o',str(binary),'./internal/service'],cwd=ROOT,env=buildenv,check=True)
 env={k:v for k,v in os.environ.items() if not k.startswith('CUA_')};relative=str(home.relative_to(ROOT));env.update(CUA_HOME=relative,CUA_TELEMETRY='0',CUA_SPACES_CLI=str(cua))
 baseline={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in ['.state/state.json','.state/owner.token','work/workflow']}
 pid=subprocess.check_output(['/usr/sbin/lsof','-tiTCP:7317','-sTCP:LISTEN'],text=True).strip();birth=subprocess.check_output(['ps','-p',pid,'-o','lstart='],text=True).strip()
 daemon=None;log=(home/'daemon.log').open('w');checks={};report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','checks':checks}
 try:
  daemon=subprocess.Popen([str(cua),'--state-dir',str(home/'sandboxes'),'daemon','start','--foreground','--socket',relative+'/cua.sock','--loopback','off'],cwd=ROOT,env=env,stdout=log,stderr=log)
  for _ in range(100):
   if (home/'cua.sock').exists():break
   assert daemon.poll() is None;time.sleep(.1)
  testenv=dict(os.environ,WORKFLOW_TEST_SITE_LOGIN_CRASH='1',WORKFLOW_SPACES_BROWSER_CONFIG=str(config))
  with (ROOT/'outputs/site-login-crash-process.txt').open('w') as output:subprocess.run([str(binary),'-test.run=^TestSiteLoginReal(CoordinatorCrash|IdentityHandoff)$','-test.v'],cwd=ROOT/'internal/service',env=testenv,stdout=output,stderr=output,check=True,timeout=240)
  result=json.loads((ROOT/'outputs/site-login-crash-checks.json').read_text());assert result['passed'] and len(result['cases'])==4;checks['four_actual_coordinator_crashes']=True
  identity=json.loads((ROOT/'outputs/site-login-identity-checks.json').read_text());assert identity['passed'] and all(identity['checks'].values());checks['actual_fixture_identity_after_synthetic_fill']=True
  status=json.loads(subprocess.check_output([str(cua),'--json','keyvault','status'],cwd=ROOT,env=env,timeout=10));assert status['server_verified'] and not status['initialized'] and status['items']==status['pending']==0;checks['real_provider_no_setup_or_requests']=True
  report['status']='passed'
 finally:
  if daemon and daemon.poll() is None:daemon.terminate();daemon.wait(20)
  log.close();checks['private_daemon_exited']=daemon is not None and daemon.poll() is not None
  checks['main_preserved']=all(hashlib.sha256((ROOT/f).read_bytes()).hexdigest()==h for f,h in baseline.items()) and subprocess.check_output(['ps','-p',pid,'-o','lstart='],text=True).strip()==birth
  if not all(checks.values()) or report['status']!='passed':report['status']='failed'
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();(ROOT/'outputs/site-login-crash-runtime.json').write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed';print(json.dumps(report))

if __name__=='__main__':main()
