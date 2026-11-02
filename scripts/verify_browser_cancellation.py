#!/usr/bin/env python3
"""Real direct/Spaces Cua cancellation, account disconnect and profile reuse.
Only private coordinator accounts and controlled fixture credentials are used.
"""
import argparse,concurrent.futures,hashlib,http.server,json,os,pathlib,socket,subprocess,threading,time,uuid
from client import ROOT,call
from verify_fixture import Browser

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--binary',type=pathlib.Path,required=True);parser.add_argument('--probe',type=pathlib.Path,required=True);parser.add_argument('--cua-driver',type=pathlib.Path,required=True);parser.add_argument('--spaces-cua',type=pathlib.Path,required=True);parser.add_argument('--spaces-runtime',type=pathlib.Path,required=True);parser.add_argument('--spaces-home',type=pathlib.Path,required=True);parser.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/browser-cancellation-cua.json');args=parser.parse_args();binary=args.binary.resolve(strict=True);probe=args.probe.resolve(strict=True)
 paths=[args.cua_driver,args.spaces_cua,args.spaces_runtime,args.spaces_home]
 if any(not p.expanduser().exists() for p in paths):parser.error('operator-supplied Cua executables and home must exist')
 driver,cua,runtime,home=(p.expanduser().resolve() for p in paths)
 state=ROOT/'work'/('browser-cancellation-'+uuid.uuid4().hex[:8]);state.mkdir(mode=0o700)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 url=f'http://127.0.0.1:{port}';saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=url
 argv=[str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(driver),'--browser-spaces-cua',str(cua),'--browser-spaces-runtime',str(runtime),'--browser-spaces-home',str(home)]
 log=(state/'service.log').open('w');process=None;checks={};report={'status':'running','controlled_fixture':True,'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'checks':checks,'captures':[]}
 def launch():
  nonlocal process
  process=subprocess.Popen(argv,cwd=ROOT,stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except (OSError,RuntimeError):assert process.poll() is None;time.sleep(.1)
  raise RuntimeError('Private coordinator unavailable')
 def confirm_closed(account,run,label):
  record=call('capture.get',account_id=account,run_id=run);report['captures'].append(record)
  assert record['state']=='interrupted' and not record.get('cleanup_error'),record
  assert record['profile_shutdown']['graceful_exit'] and not record['profile_shutdown']['fallback'],record
  proof=subprocess.run([str(probe),str(state),run],text=True,capture_output=True,check=True,timeout=15)
  report.setdefault('proofs',[]).append(json.loads(proof.stdout));checks[label+'_owned_processes_absent']=True
  return record
 try:
  launch()
  for runtime in ['direct','spaces']:
   for named in [False,True]:
    account=runtime+('-named' if named else '-temporary');env='env-'+account
    options={'browser_runtime':'spaces'} if runtime=='spaces' else {}
    call('environment.put',id=env,kind='browser',profile='cancel-'+uuid.uuid4().hex[:12] if named else '',origins=['http://127.0.0.1:7320'],**options)
    identity={'expected_identity':'fixture-alice','identity_url':'http://127.0.0.1:7320/api/whoami','sign_in_url':'http://127.0.0.1:7320/private'} if named else {}
    call('account.put',id=account,environment_id=env,**identity)
    task=call('task.create',account_id=account,description='Cancellation lifecycle probe',expected={'never':'completed'},max_actions=30)
    task=call('task.start',account_id=account,task_id=task['id']);browser=Browser(account,task['run_id']);browser.navigate('/private' if named else '/')
    if named:browser.sign_in('fixture-alice');assert browser.handoff()['identity']=='fixture-alice'
    observed=browser.search('blue');started=time.monotonic();canceled=call('task.cancel',account_id=account,task_id=task['id']);elapsed=time.monotonic()-started
    assert canceled['state']=='canceled' and elapsed<15
    report.setdefault('cancellation_seconds',{})[account]=round(elapsed,3)
    confirm_closed(account,browser.run,account);checks[account+'_task_canceled_without_false_success']=True
    try:browser.snap()
    except RuntimeError:pass
    else:raise AssertionError('Canceled capture admitted another action')
    checks[account+'_later_actions_refused']=True
    browser=Browser(account)
    try:
     browser.navigate('/private' if named else '/')
     if named:assert browser.handoff()['identity']=='fixture-alice';checks[account+'_cookie_persisted']=True
     browser.search('green')
    finally:assert browser.stop()['state']=='completed'
    checks[account+'_new_capture_without_recovery']=True
   # Account disconnect uses the same cancellation path and must retain its state.
   browser=Browser(account);browser.navigate('/private');browser.search('red')
   disconnected=call('account.disconnect',account_id=account);confirm_closed(account,browser.run,runtime+'_disconnect')
   assert call('account.get',account_id=account)['account']['state']=='disconnected';checks[runtime+'_disconnected_state_preserved']=True
   call('account.reconnect',account_id=account);browser=Browser(account)
   try:browser.navigate('/private');assert browser.handoff()['identity']=='fixture-alice'
   finally:assert browser.stop()['state']=='completed'
   checks[runtime+'_explicit_reconnect_usable']=True
  # Hold the actual HTTP response headers so Cua's navigation RPC stays in flight.
  entered,released=threading.Event(),threading.Event()
  class SlowFixture(http.server.BaseHTTPRequestHandler):
   def log_message(self,*args):pass
   def do_GET(self):
    if self.path=='/slow':entered.set();released.wait(30)
    body=b'<!doctype html><html><body><p>Local cancellation fixture</p></body></html>'
    try:self.send_response(200);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    except (BrokenPipeError,ConnectionResetError):pass
  slow=http.server.ThreadingHTTPServer(('127.0.0.1',0),SlowFixture);slow_thread=threading.Thread(target=slow.serve_forever,daemon=True);slow_thread.start();origin='http://127.0.0.1:'+str(slow.server_port)
  try:
   call('environment.put',id='slow-env',kind='browser',origins=[origin]);call('account.put',id='slow',environment_id='slow-env')
   task=call('task.create',account_id='slow',description='Cancel an in-flight local navigation',expected={'never':'completed'})
   task=call('task.start',account_id='slow',task_id=task['id']);browser=Browser('slow',task['run_id']);browser.action('browser_navigate',url=origin+'/')
   with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
    pending=executor.submit(browser.action,'browser_navigate',url=origin+'/slow')
    assert entered.wait(10),'Navigation request never reached controlled server'
    time.sleep(.2);assert not pending.done(),'Navigation RPC was not held'
    started=time.monotonic();canceled=call('task.cancel',account_id='slow',task_id=task['id']);elapsed=time.monotonic()-started
    assert canceled['state']=='canceled' and elapsed<15
    report['inflight_cancellation_seconds']=round(elapsed,3)
    try:pending.result(timeout=10)
    except RuntimeError:pass
    else:raise AssertionError('Canceled in-flight navigation reported success')
   checks['real_inflight_navigation_cancellation_bounded']=True
   failed=call('capture.get',account_id='slow',run_id=browser.run);report['forced_capture']=failed
   assert failed['state']=='interrupted' and failed.get('cleanup_error');checks['forced_driver_cleanup_remains_uncertain']=True
   try:call('capture.start',account_id='slow')
   except RuntimeError as e:assert 'cleanup remains unverified' in str(e)
   else:raise AssertionError('Uncertain forced cleanup bypassed')
   checks['uncertain_cleanup_fences_new_capture']=True
   recovered=call('capture.verify_cleanup',account_id='slow',run_id=browser.run);assert recovered['cleanup_verification'] and recovered['state']=='interrupted' and recovered['cleanup_error']==failed['cleanup_error'];report['forced_recovery']=recovered
   checks['owner_quiescence_proof_preserves_failure_history']=True
   released.set();browser=Browser('slow')
   try:browser.action('browser_navigate',url=origin+'/');browser.snap()
   finally:assert browser.stop()['state']=='completed'
   checks['explicit_recovery_allows_fresh_capture']=True
  finally:released.set();slow.shutdown();slow.server_close();slow_thread.join(5)
  # A service restart must not turn interrupted history into completion or retain a false fence.
  process.terminate();assert process.wait(45)==0;launch()
  for old in report['captures']:
   current=call('capture.get',account_id=old['account_id'],run_id=old['run_id']);assert current['state']=='interrupted' and not current.get('cleanup_error')
  checks['interrupted_history_survives_restart']=True
  browser=Browser('spaces-named')
  try:browser.navigate('/private');assert browser.handoff()['identity']=='fixture-alice';browser.search('absent')
  finally:assert browser.stop()['state']=='completed'
  checks['restart_profile_reuse']=True;report['status']='passed'
 finally:
  if process and process.poll() is None:process.terminate();process.wait(45)
  log.close();report['race_detector_reported_errors']='DATA RACE' in (state/'service.log').read_text()
  if report['status']!='passed':report['status']='failed'
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  args.output.write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed' and not report['race_detector_reported_errors'];print(json.dumps({'status':'passed','checks':len(checks),'canceled_or_disconnected_captures':len(report['captures'])}))
if __name__=='__main__':main()
