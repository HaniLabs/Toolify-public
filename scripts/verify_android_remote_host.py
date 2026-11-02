#!/usr/bin/env python3
"""Actual OpenSSH restricted command + private real ADB host, all on loopback.
No physical device is selected; this is not a geographically remote-device test.
"""
import datetime,getpass,hashlib,json,os,secrets,socket,subprocess,time,uuid
from pathlib import Path
from client import ROOT,call
from linux_verification import space_name,space_paths


def port():
 with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]

def main():
 state=ROOT/'work'/('android-remote-host-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 binary=Path(os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/workflow-remote-host')))
 owner=secrets.token_hex(32);reader=secrets.token_hex(32);host_id=str(uuid.uuid4());adb_port=port();ssh_port=port();api_port=port()
 def private(p,value):p.write_text(value);p.chmod(0o600)
 for name,value in [('owner.token',owner+'\n'),('principals.json',json.dumps({reader:'reader'}))]:private(state/name,value)
 for name in ['host-key','client-key','other-key']:subprocess.run(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-f',str(state/name)],check=True,stdout=subprocess.DEVNULL)
 fingerprint=lambda name:subprocess.check_output(['/usr/bin/ssh-keygen','-lf',str(state/(name+'.pub')),'-E','sha256'],text=True).split()[1]
 public=(state/'client-key.pub').read_text().strip();private(state/'authorized_keys','restrict '+public+'\n')
 host_cfg={'host_id':host_id,'adb_address':f'127.0.0.1:{adb_port}'};private(state/'host.json',json.dumps(host_cfg))
 config={'address':f'127.0.0.1:{ssh_port}','user':getpass.getuser(),'host_id':host_id,'host_key_sha256':fingerprint('host-key'),'identity_file':str(state/'client-key')};private(state/'client.json',json.dumps(config))
 command=f'{ROOT}/work/android/venv/bin/python -I {ROOT}/integrations/android/remote_host.py {state}/host.json'
 private(state/'sshd_config',f'''Port {ssh_port}
ListenAddress 127.0.0.1
HostKey {state}/host-key
PidFile {state}/sshd.pid
AuthorizedKeysFile {state}/authorized_keys
StrictModes yes
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
AllowUsers {getpass.getuser()}
PermitUserEnvironment no
PermitUserRC no
DisableForwarding yes
PermitTTY no
ForceCommand {command}
LogLevel ERROR
''')
 private(state/'known_hosts',f'[127.0.0.1]:{ssh_port} '+(state/'host-key.pub').read_text())
 endpoint=f'http://127.0.0.1:{api_port}';saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ.update(WORKFLOW_URL=endpoint,WORKFLOW_TOKEN=owner)
 processes=[];service=None;logs=[];checks={};report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','scope':'Real OpenSSH 10.3 restricted-command server and real isolated ADB 41 on this Mac over loopback; no physical USB or separate-host validation','private_state':str(state),'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'checks':checks}
 space_dir,_=space_paths(space_name(),ROOT/'work/cua-spaces')
 preserved_files=['.state/state.json','.state/owner.token','work/workflow',str(space_dir/'disk.qcow2')]
 preserved={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in preserved_files}
 def start(args,name,**kwargs):
  log=(state/(name+'.log')).open('w');logs.append(log);p=subprocess.Popen(args,stdout=log,stderr=log,**kwargs);processes.append(p);return p
 def launch(c):
  nonlocal service
  if service and service.poll() is None:service.terminate();service.wait(timeout=45)
  private(state/'client.json',json.dumps(c))
  service=start([str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{api_port}','--android-remote-host-config',str(state/'client.json'),'--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],'service')
  for _ in range(100):
   try:call('capabilities');return
   except Exception:
    if service.poll() is not None:raise RuntimeError('private service exited')
    time.sleep(.1)
  raise RuntimeError('service unavailable')
 def query():return call('android.remote_host.check')
 def observed(r):assert r['status']=='observed' and r['ssh_authenticated'] and r['host_id']==host_id and r['devices']==[] and r['server_version']==41,r
 try:
  adbhome=state/'adb-home';adbhome.mkdir(mode=0o700)
  adb=start([str(ROOT/'work/android/sdk/platform-tools/adb'),'-L',f'tcp:localhost:{adb_port}','--one-device','workflow-remote-inventory-no-device-'+uuid.uuid4().hex,'server','nodaemon'],'adb',env=dict(os.environ,ANDROID_USER_HOME=str(adbhome),ADB_MDNS_AUTO_CONNECT='0'))
  sshd=start(['/usr/sbin/sshd','-D','-e','-f',str(state/'sshd_config')],'sshd')
  for _ in range(100):
   if sshd.poll() is not None:raise RuntimeError('private sshd exited; inspect protected test log')
   try:
    with socket.create_connection(('127.0.0.1',ssh_port),timeout=.1):break
   except OSError:time.sleep(.1)
  else:raise RuntimeError('private sshd unavailable')
  launch(config);r=query();observed(r);report['inventory']=r;checks['real_ssh_and_real_empty_adb']=True
  for process in [adb,sshd]:
   listeners=subprocess.check_output(['/usr/sbin/lsof','-nP','-a','-p',str(process.pid),'-iTCP','-sTCP:LISTEN','-Fn'],text=True)
   addresses=[line[1:] for line in listeners.splitlines() if line.startswith('n')]
   assert addresses and all(a.startswith('127.0.0.1:') or a.startswith('[::1]:') for a in addresses),addresses
  checks['private_servers_only_loopback_listeners']=True
  os.environ['WORKFLOW_TOKEN']=reader
  try:query();raise AssertionError('reader admitted')
  except RuntimeError as e:assert 'owner required' in str(e)
  os.environ['WORKFLOW_TOKEN']=owner
  try:call('android.remote_host.check',command='shell');raise AssertionError('override admitted')
  except RuntimeError as e:assert 'takes no arguments' in str(e)
  checks['owner_and_fixed_command_boundaries']=True
  cli=json.loads(subprocess.check_output([str(binary),'call','--state',str(state),'--url',endpoint,'android.remote_host.check'],input='{}',text=True));observed(cli);checks['cli']=True
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'android_remote_host_check','arguments':{}}}
  result=json.loads(subprocess.check_output([str(binary),'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',text=True))['result'];assert not result.get('isError');observed(json.loads(result['content'][0]['text']));checks['mcp']=True
  # Attempt a shell command with the authorized test key: server ForceCommand
  # invokes the restricted helper, which refuses the unexpected original verb.
  marker=state/'must-not-exist'
  attack=subprocess.run(['/usr/bin/ssh','-F','/dev/null','-T','-o','BatchMode=yes','-o','IdentitiesOnly=yes','-o','IdentityAgent=none','-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile='+str(state/'known_hosts'),'-o','GlobalKnownHostsFile=/dev/null','-p',str(ssh_port),'-i',str(state/'client-key'),getpass.getuser()+'@127.0.0.1','touch '+str(marker)],capture_output=True,text=True,timeout=10)
  assert attack.returncode!=0 and not marker.exists() and not attack.stdout;checks['server_rejects_arbitrary_command']=True
  launch(dict(config,host_key_sha256=fingerprint('other-key')));r=query();assert r['status']=='unavailable' and not r['ssh_authenticated'] and not r['devices'];checks['wrong_host_key_refused']=True
  launch(dict(config,identity_file=str(state/'other-key')));r=query();assert r['status']=='unavailable' and not r['ssh_authenticated'];checks['wrong_client_key_refused']=True
  launch(config);private(state/'host.json',json.dumps(dict(host_cfg,host_id=str(uuid.uuid4()))));r=query();assert r['status']=='unavailable' and r['ssh_authenticated'] and r['reason']=='host_contract_mismatch' and not r['devices'];checks['wrong_host_uuid_refused']=True
  private(state/'host.json',json.dumps(host_cfg));observed(query())
  private(state/'authorized_keys','');r=query();assert r['status']=='unavailable' and not r['ssh_authenticated'];checks['server_key_revocation']=True
  private(state/'authorized_keys','restrict '+public+'\n');observed(query())
  adb.terminate();adb.wait(timeout=15);r=query();assert r['status']=='unavailable' and r['ssh_authenticated'] and not r['devices'];checks['absent_adb_not_empty_or_implicitly_started']=True
  with socket.socket() as sock:assert sock.connect_ex(('127.0.0.1',adb_port))!=0
  sshd.terminate();sshd.wait(timeout=15);r=query();assert r['status']=='unavailable' and not r['ssh_authenticated'];checks['absent_ssh_no_local_fallback']=True
  invalid=state/'invalid-service';private(state/'invalid.json',json.dumps(dict(config,address='example.com:22')))
  p=subprocess.run([str(binary),'serve','--state',str(invalid),'--android-remote-host-config',str(state/'invalid.json')],capture_output=True,text=True,timeout=10);assert p.returncode!=0 and not invalid.exists();checks['invalid_config_before_service_state']=True
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/android-remote-host-browser.json')],check=True);checks['fresh_browser_go_regression']=True
  report['status']='passed'
 finally:
  for p in reversed(processes):
   if p.poll() is None:p.terminate();p.wait(timeout=45)
  checks['private_processes_exited']=all(p.poll() is not None for p in processes)
  for log in logs:log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  report['preserved_files']={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest()==h for f,h in preserved.items()}
  if not all(report['preserved_files'].values()):report['status']='failed'
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();(ROOT/'outputs/android-remote-host-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed';print(json.dumps({'status':report['status'],'checks':len(checks)}))

if __name__=='__main__':main()
