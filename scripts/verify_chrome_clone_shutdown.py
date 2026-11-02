#!/usr/bin/env python3
"""Real owned Chrome shutdown checks. Never deletes clone directories.
A clone directory is filesystem diagnostic data; du is not unique APFS usage.
"""
import datetime,json,os,pathlib,socket,subprocess,time,uuid
from client import ROOT,call

def main():
 binary=os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/workflow-clone-fix'))
 userdir=pathlib.Path(subprocess.check_output(['getconf','DARWIN_USER_DIR'],text=True).strip())
 clones=userdir.parent/'X/com.google.Chrome.code_sign_clone'
 def inventory():return {p.name for p in clones.iterdir() if p.is_dir() and p.name.startswith('code_sign_clone.')} if clones.exists() else set()
 state=ROOT/'work'/('chrome-clones-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
 log=(state/'service.log').open('w')
 process=subprocess.Popen([binary,'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
 report={'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),'state_directory':str(state),'clone_root':str(clones),'checks':[],'deleted_clones':False,'physical_reclamation_measured':False}
 try:
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');break
   except Exception:
    if process.poll() is not None:raise RuntimeError('service exited')
    time.sleep(.1)
  else:raise RuntimeError('service not ready')
  for named in [False,True]:
   account='clone-'+uuid.uuid4().hex[:8]
   call('environment.put',id=account,kind='browser',profile=account if named else '',origins=['http://127.0.0.1:7320'])
   call('account.put',id=account,environment_id=account,principals=['agent'])
   before=inventory();run=call('capture.start',account_id=account)['run_id']
   try:
    call('capture.action',account_id=account,run_id=run,tool='browser_navigate',arguments={'url':'http://127.0.0.1:7320/'})
    during=inventory();created=during-before
    assert created,'Chrome did not create a clone during the check; cannot prove clone cleanup'
   finally:stop=call('capture.stop',account_id=account,run_id=run)
   assert stop['state']=='completed' and stop['profile_shutdown']['graceful_exit'] and not stop['profile_shutdown']['fallback'],stop
   deadline=time.monotonic()+10
   while created & inventory() and time.monotonic()<deadline:time.sleep(.1)
   remaining=created & inventory();assert not remaining,remaining
   record=call('capture.get',account_id=account,run_id=run)
   assert record['profile_shutdown']['graceful_exit'] and record['state']=='completed',record
   report['checks'].append({'named_profile':named,'run_id':run,'new_clones_observed':sorted(created),'new_clones_remaining':sorted(remaining),'shutdown':stop['profile_shutdown'],'persisted_receipt':True})
  regression=ROOT/'outputs/chrome-clone-go-regression.json'
  before=inventory()
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(regression)],cwd=ROOT,env=os.environ,check=True)
  outcome=json.loads(regression.read_text())
  for key in ['coverage','validation_coverage']:assert outcome[key]['profile_shutdown']['graceful_exit'],outcome[key]
  deadline=time.monotonic()+10
  while inventory()-before and time.monotonic()<deadline:time.sleep(.1)
  assert not inventory()-before,'fresh Cua/Go regression left clones'
  report['real_cua_go_regression']=str(regression);report['regression_left_new_clones']=False
  report['final_clone_count']=len(inventory());report['existing_clones_untouched']=before<=inventory()
  report['all_checks_passed']=True
 finally:
  process.terminate();process.wait(timeout=45);log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/chrome-clone-shutdown-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps(report,indent=2))
if __name__=='__main__':main()
