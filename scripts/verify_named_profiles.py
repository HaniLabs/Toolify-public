#!/usr/bin/env python3
"""Real Cua cookie/localStorage persistence with two isolated fixture accounts.
No profile export, cookie injection, production credentials or Cua source edits.
"""
import argparse,importlib.util,json,os,pathlib,socket,subprocess,threading,time,urllib.error,uuid
from http.server import ThreadingHTTPServer
from client import call,ROOT
from verify_fixture import Browser
from verify_profile_persistence import profile,disk_summary
spec=importlib.util.spec_from_file_location('profile_fixture',ROOT/'examples/catalog/server.py');fixture_module=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture_module)
NOTES=b'''<label for="profile-note">Profile note</label><input id="profile-note"><button id="save-note">Save note</button><p id="saved-note"></p><script>function showNote(){document.getElementById('saved-note').textContent='Saved note: '+(localStorage.getItem('workflow-public-note')||'empty')}showNote();document.getElementById('save-note').onclick=()=>{localStorage.setItem('workflow-public-note',document.getElementById('profile-note').value);showNote()}</script>'''
class Fixture(fixture_module.Handler):
 def log_message(self,*args):pass
 def do_GET(self):
  if self.path in ['/','/private']:
   body=fixture_module.HTML+NOTES;self.send_response(200);self.send_header('Content-Type','text/html');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body);return
  return super().do_GET()
def main():
 parser=argparse.ArgumentParser();parser.add_argument('--binary',type=pathlib.Path,default=ROOT/'work/workflow-profile');parser.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/named-profile-checks.json');args=parser.parse_args()
 suffix=uuid.uuid4().hex[:10];state=ROOT/'work'/('named-profiles-'+suffix);state.mkdir()
 fixture=ThreadingHTTPServer(('127.0.0.1',0),Fixture);threading.Thread(target=fixture.serve_forever,daemon=True).start();origin=f'http://127.0.0.1:{fixture.server_port}'
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';log=open(state/'service.log','w');process=None;browser=None
 old={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']}
 def start_service():
  process=subprocess.Popen([str(args.binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_URL']=endpoint;os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return process
   except (FileNotFoundError,ConnectionError,urllib.error.URLError):time.sleep(.05)
  raise RuntimeError('service did not start')
 def open_profile(account):
  browser=Browser(account);browser.action('browser_navigate',url=origin+'/private');return browser
 def note_is(browser,note):
  snapshot=browser.snap()
  return any(r.get('name')=='Saved note: '+note for r in snapshot['result']['content_refs'])
 def stop_profile(browser):
  result=browser.stop();shutdown=result['profile_shutdown']
  assert shutdown['graceful_exit'] and not shutdown['fallback'],result
  record=call('capture.get',account_id=browser.account,run_id=browser.run);assert record['profile_shutdown']==shutdown
  return result
 try:
  process=start_service();initial=[];paths={};reopens=[]
  for account in ['alice','bob']:
   call('environment.put',id='env-'+account,kind='browser',profile='workflow-profile-'+account+'-'+suffix,origins=[origin])
   call('account.put',id=account,environment_id='env-'+account,expected_identity='fixture-'+account,identity_url=origin+'/api/whoami',sign_in_url=origin+'/private')
   browser=open_profile(account);paths[account]=profile(account,browser.run);assert note_is(browser,'empty')
   browser.click('Sign in as fixture-'+account);assert browser.handoff()['identity']=='fixture-'+account
   ref=next(r['ref'] for r in browser.snap()['result']['refs'] if r['role']=='textbox' and r['name']=='Profile note');browser.action('browser_type',ref=ref,text='public-'+account,replace=True);browser.click('Save note');assert note_is(browser,'public-'+account)
   result=stop_profile(browser);initial.append({'account':account,'run_id':browser.run,'shutdown':result['profile_shutdown'],'disk':disk_summary(paths[account])});browser=None
   assert initial[-1]['disk']['fixture_cookie_rows']==1
  assert paths['alice']!=paths['bob']
  for cycle in range(3):
   for account in ['alice','bob']:
    browser=open_profile(account);assert profile(account,browser.run)==paths[account]
    identity=browser.handoff()['identity'];assert identity=='fixture-'+account
    assert note_is(browser,'public-'+account)
    result=stop_profile(browser);reopens.append({'cycle':cycle+1,'account':account,'run_id':browser.run,'identity':identity,'own_local_storage':True,'same_owned_profile_directory':True,'shutdown':result['profile_shutdown']});browser=None
  # Graceful service shutdown must close an active named browser before ending Driver.
  browser=open_profile('alice');active_run=browser.run;assert browser.handoff()['identity']=='fixture-alice'
  process.terminate();assert process.wait(timeout=20)==0;browser=None;process=start_service()
  interrupted=call('capture.get',account_id='alice',run_id=active_run);assert interrupted['state']=='interrupted' and interrupted['profile_shutdown']['graceful_exit'],interrupted
  browser=open_profile('alice');restart_identity=browser.handoff()['identity'];assert restart_identity=='fixture-alice' and note_is(browser,'public-alice');stop_profile(browser);browser=None
  # Stored cookie persistence does not override server-side expiry or identity verification.
  fixture_module.SESSIONS.clear()
  browser=open_profile('alice');expired=False;wrong=False
  try:browser.handoff()
  except RuntimeError as error:expired='needs-sign-in' in str(error)
  assert expired
  browser.click('Sign in as fixture-bob')
  try:browser.handoff()
  except RuntimeError as error:wrong='wrong active account' in str(error)
  assert wrong
  browser.click('Sign in as fixture-alice');assert browser.handoff()['identity']=='fixture-alice';stop_profile(browser);browser=None
  report={'controlled_fixture':True,'driver_version':'0.37.0','cookie_type':'HttpOnly; SameSite=Strict; Max-Age=600','accounts':2,'initial':initial,'reopens':reopens,'all_reopens_authenticated':True,'local_storage_isolated_and_persisted':True,'service_shutdown_capture':interrupted,'service_restart_identity':restart_identity,'server_expiry_rejected':expired,'wrong_identity_rejected':wrong,'private_state':str(state),'scope':'This macOS runtime, persistent fixture cookie and localStorage only; no claim for session cookies, arbitrary authentication, crash durability or other platforms'}
  process.terminate();assert process.wait(timeout=20)==0
  assert 'DATA RACE' not in (state/'service.log').read_text()
  report['race_detector_including_shutdown']='no reports'
  args.output.write_text(json.dumps(report,indent=2));print(json.dumps({'report':str(args.output),'reopens':len(reopens),'accounts':2,'service_restart_identity':restart_identity,'expiry_rejected':expired,'wrong_identity_rejected':wrong},indent=2))
 finally:
  if browser is not None:
   try:browser.stop()
   except Exception:pass
  if process is not None and process.poll() is None:process.terminate();process.wait(timeout=20)
  fixture.shutdown();fixture.server_close();log.close()
  for k,v in old.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
if __name__=='__main__':main()
