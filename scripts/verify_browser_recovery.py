#!/usr/bin/env python3
"""Crash only private test processes; recovery itself performs no termination."""
import json,os,signal,socket,subprocess,time,uuid
from client import call,ROOT

def main():
 state=ROOT/'work'/('browser-recovery-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 reader=uuid.uuid4().hex+uuid.uuid4().hex;(state/'principals.json').write_text(json.dumps({reader:'reader'}))
 argv=[str(ROOT/'work/workflow-browser-recovery'),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')]
 log=(state/'service.log').open('w');saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']}
 process=None;driver=None;controllers=[];browser=None;browser_identity=None;active=None
 report={'scope':'private Cua browser crash/recovery on macOS; no production account','state_directory':str(state),'checks':{}}
 def identity(pid):return subprocess.run(['/bin/ps','-ww','-p',str(pid),'-o','lstart=,command='],capture_output=True,text=True).stdout.strip()
 def start():
  nonlocal process
  process=subprocess.Popen(argv,stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:
    if process.poll() is not None:raise RuntimeError('Private service exited')
    time.sleep(.1)
  raise RuntimeError('Service unavailable')
 def denied(op,phrase='',**args):
  try:call(op,account_id='browser',**args)
  except RuntimeError as e:
   assert phrase in str(e),str(e);return str(e)
  raise AssertionError('Unexpected success: '+op)
 def terminate_group():
  nonlocal browser
  if browser and identity(browser)==browser_identity:
   assert os.getpgid(browser)==browser
   os.killpg(browser,signal.SIGTERM)
   for _ in range(100):
    status=subprocess.run(['/bin/ps','-p',str(browser),'-o','stat='],capture_output=True,text=True).stdout.strip()
    if not status or status.startswith('Z'):break
    time.sleep(.1)
   else:raise RuntimeError('Owned test browser did not exit')
  browser=None
 try:
  os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}';start();owner=os.environ['WORKFLOW_TOKEN']
  call('environment.put',id='env',kind='browser',profile='recovery-'+uuid.uuid4().hex[:10],origins=['http://127.0.0.1:7320'])
  call('account.put',id='browser',environment_id='env',principals=['reader'])
  task=call('task.create',account_id='browser',description='Observe catalog through Cua; hold for private crash recovery check.',expected={'text':'Catalog lookup'})
  task=call('task.start',account_id='browser',task_id=task['id']);active=task['run_id']
  call('capture.action',account_id='browser',run_id=active,tool='browser_navigate',arguments={'url':'http://127.0.0.1:7320'})
  snap=call('capture.action',account_id='browser',run_id=active,tool='get_browser_state',arguments={'snapshot_format':'semantic_v2'})
  report['before_evidence']=snap['evidence_ref']
  stored=json.loads((state/'state.json').read_text());ownership=stored['browser_ownership'][active]
  browser=ownership['pid'];browser_identity=identity(browser);assert browser_identity and os.getpgid(browser)==browser
  assert 'browser_ownership' not in call('capture.get',account_id='browser',run_id=active)
  rows=subprocess.check_output(['/bin/ps','-ww','-axo','pid=,ppid=,command='],text=True).splitlines()
  candidates=[]
  for line in rows:
   fields=line.strip().split(None,2)
   if len(fields)==3 and fields[1]==str(process.pid) and 'cua-driver' in fields[2]:candidates.append(int(fields[0]))
  assert len(candidates)==1, 'Exact private Driver child unavailable'
  driver=candidates[0]
  denied('capture.verify_cleanup',run_id=active)
  print('Crashing only private Driver/service; browser deliberately remains live',flush=True)
  controllers=[(x['pid'],identity(x['pid'])) for x in ownership['controllers']]
  for pid,_ in controllers:os.kill(pid,signal.SIGSTOP)
  process.kill();process.wait(timeout=10);start()
  assert identity(browser)==browser_identity,'Orphan browser absent before refusal test'
  record=call('capture.get',account_id='browser',run_id=active);assert record['state']=='interrupted' and record['cleanup_error']
  report['interrupted_capture']=record
  report['checks']['new_capture_fenced']=denied('capture.start',phrase='cleanup remains unverified')
  report['checks']['live_browser_refused']=denied('capture.verify_cleanup',phrase='browser process is still running',run_id=active)
  assert identity(browser)==browser_identity,'Recovery terminated the browser'
  os.environ['WORKFLOW_TOKEN']=reader
  report['checks']['non_owner_refused']=denied('capture.verify_cleanup',phrase='owner required',run_id=active)
  os.environ['WORKFLOW_TOKEN']=owner
  # Test harness alone terminates its previously identified private group.
  terminate_group()
  report['checks']['controller_only_refused']=denied('capture.verify_cleanup',phrase='controller is still running',run_id=active)
  for pid,ident in controllers:
   if identity(pid)==ident:os.kill(pid,signal.SIGKILL)
  controllers=[];driver=None
  time.sleep(.3)
  recovered=call('capture.verify_cleanup',account_id='browser',run_id=active)
  assert recovered['cleanup_error']==record['cleanup_error'] and recovered['state']=='interrupted' and recovered['cleanup_verification']
  proof=call('evidence.search',account_id='browser',run_id=active,kind='capture.cleanup_verified',limit=10)['events']
  assert len(proof)==1 and proof[0]['data']['proof']['process_group_absent'] and ownership['profile_directory'] not in json.dumps(proof)
  report['recovered_capture']=recovered;report['proof_event']=proof[0]
  old=active;active=None
  process.terminate();process.wait(timeout=20);start()
  assert call('capture.get',account_id='browser',run_id=old)['cleanup_verification']==recovered['cleanup_verification']
  preserved=call('task.get',account_id='browser',task_id=task['id']);assert preserved['state']=='interrupted' and preserved['run_id']==old
  report['checks']['receipt_survived_restart']=True;report['checks']['task_not_replayed']=True
  new=call('capture.start',account_id='browser');active=new['run_id'];assert active!=old
  call('capture.action',account_id='browser',run_id=active,tool='browser_navigate',arguments={'url':'http://127.0.0.1:7320'})
  after=call('capture.action',account_id='browser',run_id=active,tool='get_browser_state',arguments={'snapshot_format':'semantic_v2'})
  assert 'Catalog lookup' in json.dumps(after)
  call('capture.stop',account_id='browser',run_id=active)
  final=call('capture.get',account_id='browser',run_id=active);assert final['state']=='completed' and not final.get('cleanup_error')
  report['reopened_capture']=final;report['after_evidence']=after['evidence_ref'];active=None;report['status']='passed'
 finally:
  for pid,ident in controllers:
   if identity(pid)==ident:
    try:os.kill(pid,signal.SIGKILL)
    except ProcessLookupError:pass
  if driver:
   try:os.kill(driver,signal.SIGKILL)
   except ProcessLookupError:pass
  terminate_group()
  if active:
   try:call('capture.stop',account_id='browser',run_id=active)
   except Exception:pass
  if process and process.poll() is None:process.terminate();process.wait(timeout=20)
  log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/browser-recovery-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'report':'outputs/browser-recovery-checks.json'}))
if __name__=='__main__':main()
