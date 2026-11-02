#!/usr/bin/env python3
"""Real Cua emulator over real restricted SSH; synthetic USB metadata explicit.
Internal remote transport validation, not product remote capture integration.
"""
import asyncio,datetime,getpass,hashlib,json,os,socket,subprocess,uuid
from pathlib import Path
from android_usb_fixture import ROOT,usb_fixture
from verify_android_usb import Service
from linux_verification import space_name,space_paths

async def main():
 state=ROOT/'work'/('remote-control-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 def private(p,value):p.write_text(value);p.chmod(0o600)
 for name in ['host-key','client-key']:subprocess.run(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-f',str(state/name)],check=True)
 host_id=str(uuid.uuid4());fingerprint=subprocess.check_output(['/usr/bin/ssh-keygen','-lf',str(state/'host-key.pub'),'-E','sha256'],text=True).split()[1]
 private(state/'authorized_keys','restrict '+(state/'client-key.pub').read_text())
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));ssh_port=sock.getsockname()[1]
 config={'address':f'127.0.0.1:{ssh_port}','user':getpass.getuser(),'host_id':host_id,'host_key_sha256':fingerprint,'identity_file':str(state/'client-key')};private(state/'client.json',json.dumps(config))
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
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','scope':'Internal Go remote transport through actual restricted OpenSSH and pinned Cua into a real owned emulator with explicitly synthetic USB metadata; no physical remote host or product API admission','checks':{},'private_state':str(state),'physical_usb_verified':False,'product_remote_capture_integrated':False};checks=report['checks']
 space_dir,_=space_paths(space_name(),ROOT/'work/cua-spaces')
 files=['.state/state.json','.state/owner.token','work/workflow',str(space_dir/'disk.qcow2')]
 before={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in files}
 deployment=json.loads((ROOT/'outputs/android-remote-host-deployment.json').read_text());baseline=json.loads((ROOT/'work/deploy-remote-host/before.json').read_text());protected={p:b for p,b in baseline['processes'].items() if p!=str(baseline['main_pid'])};protected[str(deployment['main_pid'])]=deployment['main_birth']
 assert all(subprocess.check_output(['ps','-p',p,'-o','lstart='],text=True).strip()==birth for p,birth in protected.items())
 sshd=holder=service=fixture=None;sshlog=(state/'sshd.log').open('w');go_log=(state/'go.log').open('w');processes=[]
 async def runner(mode):
  p=await asyncio.create_subprocess_exec(str(ROOT/'work/verify-android-remote-control'),str(state/'client.json'),str(state/'client'),mode,stdout=asyncio.subprocess.PIPE,stderr=go_log);processes.append(p)
  raw=await asyncio.wait_for(p.stdout.read(),240);code=await p.wait()
  if code:raise RuntimeError('Go remote '+mode+' failed; protected verifier log retained')
  value=json.loads(raw);assert value['status']=='passed';checks.update(value['checks']);return value
 try:
  print('Preparing controlled emulator; SSH host transport remains private',flush=True)
  async with usb_fixture() as fixture:
   private(state/'host.json',json.dumps({'host_id':host_id,'adb_address':fixture['address'],'devices':{'phone':{'serial':fixture['serial'],'package':'com.android.settings'}}}))
   sshd=subprocess.Popen(['/usr/sbin/sshd','-D','-e','-f',str(state/'sshd_config')],stdout=sshlog,stderr=sshlog)
   for _ in range(100):
    if sshd.poll() is not None:raise RuntimeError('Private SSH server exited')
    try:
     reader,writer=await asyncio.open_connection('127.0.0.1',ssh_port);writer.close();await writer.wait_closed();break
    except OSError:await asyncio.sleep(.1)
   else:raise RuntimeError('Private SSH listener unavailable')
   print('Running real Cua snapshot, observed tap and Battery comparison over SSH',flush=True)
   await runner('normal')
   holder=await asyncio.create_subprocess_exec(str(ROOT/'work/verify-android-remote-control'),str(state/'client.json'),str(state/'client'),'hold',stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=go_log);processes.append(holder)
   ready=json.loads(await asyncio.wait_for(holder.stdout.readline(),60));assert ready['ready']
   # The real heartbeat advances the durable protocol sequence without issuing
   # another device command. Do not infer liveness from a state file alone.
   await asyncio.sleep(12);assert holder.returncode is None
   key=hashlib.sha256(fixture['serial'].encode()).hexdigest();marker=ROOT/'work/android/attached-leases'/key/'attachment.json'
   record=json.loads(marker.read_text());assert record['remote_seq']>=2 and record['phase']=='active';checks['live_authenticated_heartbeat']=True
   holder.kill();assert await holder.wait()==-9
   for _ in range(100):
    record=json.loads(marker.read_text())
    if record['phase']=='uncertain':break
    await asyncio.sleep(.1)
   else:raise RuntimeError('Remote host did not fence coordinator loss')
   checks['real_coordinator_death_leaves_host_fence']=True
   local=await asyncio.create_subprocess_exec(str(ROOT/'work/android/venv/bin/python'),'-u',str(ROOT/'integrations/android/attached_bridge.py'),str(state/'local-conflict'),'com.android.settings',fixture['address'],fixture['serial'],stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=go_log);processes.append(local)
   denial=json.loads(await asyncio.wait_for(local.stdout.readline(),10));assert 'verification' in denial['error'];assert await local.wait()==76;checks['local_attachment_obeys_remote_uncertainty_fence']=True
   print('Verifying held cleanup lease, abandoned proof, explicit commit and fresh attachment',flush=True)
   await runner('recover')
   await fixture['owner_read']();checks['external_device_and_original_owner_retained']=True
  checks['fixture_runtime_and_copy_cleanup']=fixture.get('owner_cleanup_verified') is True and fixture.get('test_copy_removed') is True
  assert checks['fixture_runtime_and_copy_cleanup']
  print('Remote lifecycle passed; running browser regression after emulator cleanup',flush=True)
  service=Service(state/'product','',binary=ROOT/'work/workflow-remote-control');await service.start()
  env=dict(os.environ,WORKFLOW_URL=service.url,WORKFLOW_TOKEN=service.token)
  p=await asyncio.create_subprocess_exec(str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/android-remote-control-browser.json'),env=env)
  assert await p.wait()==0;checks['fresh_browser_go_regression']=True
  report['status']='passed'
 finally:
  if service:await service.stop();service.log.close()
  for p in processes:
   if p.returncode is None:p.terminate();await asyncio.wait_for(p.wait(),45)
  if sshd and sshd.poll() is None:sshd.terminate();await asyncio.to_thread(sshd.wait,20)
  sshlog.close();go_log.close()
  report['preserved_files']={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest()==h for f,h in before.items()}
  report['shared_processes_preserved']=all(subprocess.check_output(['ps','-p',p,'-o','lstart='],text=True).strip()==birth for p,birth in protected.items())
  if fixture:report['fixture']={k:v for k,v in fixture.items() if k in ['physical_usb_verified','host_queries','device_connections','owner_anr_waits','owner_app_ready_before_product','owner_cleanup_verified','test_copy_removed']}
  if not all(report['preserved_files'].values()) or not report['shared_processes_preserved']:report['status']='failed'
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();(ROOT/'outputs/android-remote-control-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed';print(json.dumps({'status':report['status'],'checks':len(checks)}))

if __name__=='__main__':asyncio.run(main())
