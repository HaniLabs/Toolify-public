#!/usr/bin/env python3
"""Public local Spaces browser integration and actual coordinator interruption.
No vault setup/import/request; controlled fixture authentication only.
"""
import argparse,datetime,hashlib,json,os,pathlib,socket,subprocess,time,uuid
from client import ROOT,call

def verify_task(checks,report):
 from verify_fixture import Browser
 expected={'items':[],'query':'absent','total_stock':0}
 task=call('task.create',account_id='spaces-account',description='Find products matching absent and verify the visible empty result.',expected=expected,max_actions=30)
 task=call('task.start',account_id='spaces-account',task_id=task['id']);run=task['run_id']
 class TaskBrowser(Browser):
  def action(self,tool,**arguments):return call('task.action',account_id=self.account,task_id=task['id'],tool=tool,arguments=arguments)
 browser=TaskBrowser('spaces-account',run)
 try:
  browser.navigate();before=call('capture.get',account_id='spaces-account',run_id=run)
  call('task.takeover',account_id='spaces-account',task_id=task['id'],reason='Controlled pause and same-session continuation check')
  try:browser.navigate()
  except RuntimeError:pass
  else:raise AssertionError('Paused task accepted navigation')
  resumed=call('task.continue',account_id='spaces-account',task_id=task['id']);assert resumed['state']=='running' and resumed['run_id']==run
  assert call('capture.get',account_id='spaces-account',run_id=run)['process_id']==before['process_id']
  checks['task_pause_continue_same_browser']=True
  outcome=browser.search('absent');assert outcome['expected']==expected
  finished=call('task.complete',account_id='spaces-account',task_id=task['id'],outcome_evidence=outcome['outcome_evidence']);assert finished['state']=='completed'
  ended=call('capture.get',account_id='spaces-account',run_id=run);assert ended['state']=='completed' and not ended.get('cleanup_error')
  checks['task_protected_outcome_and_cleanup']=True;report['completed_task']=finished
 finally:
  current=call('task.get',account_id='spaces-account',task_id=task['id'])
  if current['state'] not in ['completed','canceled','interrupted']:call('task.cancel',account_id='spaces-account',task_id=task['id'])

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--skip-crash',action='store_true');args=parser.parse_args()
 os.umask(0o077)
 home=ROOT/'work'/('sp-'+uuid.uuid4().hex[:8]);home.mkdir(mode=0o700)
 state=home/'product';state.mkdir(mode=0o700)
 cua=pathlib.Path(os.environ['WORKFLOW_KEYVAULT_CUA']).resolve()
 for binary in [cua,cua.with_name('cua-spacesd')]:subprocess.run(['/usr/bin/codesign','--verify','--strict',str(binary)],check=True,capture_output=True)
 cfg={'CLI':str(cua),'Runtime':str(cua.with_name('cua-spacesd')),'Home':str(home)};cfgpath=home/'config.json';cfgpath.write_text(json.dumps(cfg))
 relative=str(home.relative_to(ROOT));env={k:v for k,v in os.environ.items() if not k.startswith('CUA_')};env.update(CUA_HOME=relative,CUA_TELEMETRY='0',CUA_SPACES_CLI=str(cua))
 baseline={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in ['.state/state.json','.state/owner.token','work/workflow']}
 main_pid=subprocess.check_output(['/usr/sbin/lsof','-tiTCP:7317','-sTCP:LISTEN'],text=True).strip();main_birth=subprocess.check_output(['ps','-p',main_pid,'-o','lstart='],text=True).strip()
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};daemon=service=None;dlog=(home/'daemon.log').open('w');slog=(state/'service.log').open('w')
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','checks':{},'scope':'Public local macOS Spaces-owned browser API/MCP/CLI, actual crash recovery, controlled cookie identity recovery and saved Go. No Keyvault password use or remote/VM/platform proof.'};checks=report['checks']
 binary=ROOT/'work/workflow-spaces-public'
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 url=f'http://127.0.0.1:{port}'
 flags=['--browser-spaces-cua',cfg['CLI'],'--browser-spaces-runtime',cfg['Runtime'],'--browser-spaces-home',cfg['Home']]
 def start():
  nonlocal service
  service=subprocess.Popen([str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')]+flags,stdout=slog,stderr=slog)
  os.environ['WORKFLOW_URL']=url
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except OSError:assert service.poll() is None;time.sleep(.1)
  raise RuntimeError('private service unavailable')
 try:
  daemon=subprocess.Popen([str(cua),'--state-dir',str(home/'sandboxes'),'daemon','start','--foreground','--socket',relative+'/cua.sock','--loopback','off'],cwd=ROOT,env=env,stdout=dlog,stderr=dlog)
  for _ in range(100):
   if (home/'cua.sock').exists():break
   assert daemon.poll() is None;time.sleep(.1)
  crashenv=dict(os.environ,WORKFLOW_TEST_SPACES_CRASH='1',WORKFLOW_SPACES_BROWSER_CONFIG=str(cfgpath))
  if not args.skip_crash:
   print('Testing six actual coordinator crash boundaries',flush=True)
   with (ROOT/'outputs/spaces-browser-crash-process.txt').open('w') as crashlog:
    subprocess.run([str(ROOT/'work/spaces-browser-service-tests'),'-test.run=^TestSpacesBrowserRealCrashRecovery$','-test.v'],cwd=ROOT/'internal/service',env=crashenv,stdout=crashlog,stderr=crashlog,check=True,timeout=240)
  crash=json.loads((ROOT/'outputs/spaces-browser-crash-checks.json').read_text());assert crash['passed'] and len(crash['cases'])==6;checks['six_actual_coordinator_crash_boundaries']=True
  start();assert call('capabilities')['spaces_browser']['configured'];checks['configured_capability']=True
  created=call('account.create',id='spaces-account',origins=['http://127.0.0.1:7320'],browser_runtime='spaces');assert created['environment']['browser_runtime']=='spaces';checks['owner_onboarding']=True
  started=call('capture.start',account_id='spaces-account');run=started['run_id'];assert started['binding']['spaces_browser']['driver_version']=='0.38.0'
  call('capture.action',account_id='spaces-account',run_id=run,tool='browser_navigate',arguments={'url':'http://127.0.0.1:7320/'})
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'capture_action','arguments':{'account_id':'spaces-account','run_id':run,'tool':'get_browser_state','arguments':{'snapshot_format':'semantic_v2'}}}}
  mcp=subprocess.run([str(binary),'mcp','--url',url],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True,timeout=15)
  result=json.loads(mcp.stdout)['result'];assert not result.get('isError');value=json.loads(result['content'][0]['text']);assert value['result']['refs'];checks['mcp_capture_action']=True
  cli=subprocess.run([str(binary),'call','--url',url,'capture.get'],input=json.dumps({'account_id':'spaces-account','run_id':run}),capture_output=True,text=True,check=True,timeout=15);record=json.loads(cli.stdout);assert record['state']=='running';checks['cli_capture_get']=True
  assert str(state) not in cli.stdout and 'spaces_browser_ownership' not in cli.stdout;checks['private_ownership_withheld']=True
  stopped=call('capture.stop',account_id='spaces-account',run_id=run);assert stopped['state']=='completed' and stopped['profile_shutdown']['graceful_exit'];checks['public_capture_cleanup']=True
  service.terminate();service.wait(45);start();account=call('account.get',account_id='spaces-account');assert account['account']['environment_id']==created['environment']['id']
  reopened=call('capture.start',account_id='spaces-account');assert reopened['binding']['spaces_browser']['driver_version']=='0.38.0';run=reopened['run_id'];assert call('capture.stop',account_id='spaces-account',run_id=run)['state']=='completed';checks['public_restart_and_profile_reopen']=True
  verify_task(checks,report)
  print('Testing controlled authenticated Go handoff and identity recovery through Spaces',flush=True)
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--auth','--broker','--browser-runtime','spaces','--output',str(ROOT/'outputs/spaces-browser-auth-go.json')],check=True,timeout=240)
  checks['three_fresh_authenticated_go_ui_comparisons_and_identity_recovery']=True
  print('Testing existing direct Driver regression',flush=True)
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/spaces-browser-public-direct-regression.json')],check=True,timeout=180)
  checks['three_fresh_direct_driver_go_ui_comparisons']=True
  service.terminate();service.wait(45)
  print('Testing delegated interactive Go, schedule, cancellation and revocation through Spaces',flush=True)
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_interactive_product.py','--binary',str(binary),'--spaces-config',str(cfgpath),'--output',str(ROOT/'outputs/spaces-browser-interactive-go.json')],check=True,timeout=240)
  checks['interactive_go_grants_validation_schedule_and_revocation']=True
  provider=json.loads(subprocess.check_output([str(cua),'--json','keyvault','status'],cwd=ROOT,env=env,timeout=10));assert provider['server_verified'] and not provider['initialized'] and provider['items']==provider['pending']==0;checks['no_vault_setup_or_request']=True
  report['status']='passed'
 finally:
  if service and service.poll() is None:service.terminate();service.wait(45)
  if daemon and daemon.poll() is None:daemon.terminate();daemon.wait(20)
  dlog.close();slog.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  checks['private_services_exited']=(not service or service.poll() is not None) and (not daemon or daemon.poll() is not None)
  checks['main_preserved']=all(hashlib.sha256((ROOT/f).read_bytes()).hexdigest()==h for f,h in baseline.items()) and subprocess.check_output(['ps','-p',main_pid,'-o','lstart='],text=True).strip()==main_birth
  if not all(checks.values()) or report['status']!='passed':report['status']='failed'
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();(ROOT/'outputs/spaces-browser-product-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed';print(json.dumps({'status':report['status'],'checks':len(checks)}))
if __name__=='__main__':main()
