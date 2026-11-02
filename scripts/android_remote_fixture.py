"""Owned loopback SSH fixture; never changes user's SSH configuration."""
import asyncio,contextlib,getpass,json,socket,subprocess,uuid
from android_usb_fixture import ROOT,usb_fixture
from verify_android_usb import Service

class RemoteService(Service):
 def __init__(self,root,config,binary=None,request_timeout=125):
  super().__init__(root,'',binary=binary or ROOT/'work/workflow-android-remote',request_timeout=request_timeout)
  self.config=config
 async def start(self):
  self.process=subprocess.Popen([str(self.binary),'serve','--state',str(self.root),'--addr',f'127.0.0.1:{self.port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--android-remote-host-config',str(self.config)],stdout=self.log,stderr=self.log)
  for _ in range(100):
   try:self.token=(self.root/'owner.token').read_text().strip();await self.call('capabilities');return
   except Exception:
    if self.process.poll() is not None:raise RuntimeError('private remote service exited')
    await asyncio.sleep(.1)
  raise RuntimeError('private remote service not ready')

@contextlib.asynccontextmanager
async def ssh_host_fixture(state,adb_address,serial,package='com.android.settings'):
 state.mkdir(mode=0o700)
 def private(path,text):path.write_text(text);path.chmod(0o600)
 for name in ['host-key','client-key']:subprocess.run(['/usr/bin/ssh-keygen','-q','-t','ed25519','-N','','-f',str(state/name)],check=True)
 host_id=str(uuid.uuid4());fingerprint=subprocess.check_output(['/usr/bin/ssh-keygen','-lf',str(state/'host-key.pub'),'-E','sha256'],text=True).split()[1]
 private(state/'authorized_keys','restrict '+(state/'client-key.pub').read_text())
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 private(state/'client.json',json.dumps({'address':f'127.0.0.1:{port}','user':getpass.getuser(),'host_id':host_id,'host_key_sha256':fingerprint,'identity_file':str(state/'client-key')}))
 private(state/'host.json',json.dumps({'host_id':host_id,'adb_address':adb_address,'devices':{'phone':{'serial':serial,'package':package}}}))
 command=f'{ROOT}/work/android/venv/bin/python -I {ROOT}/integrations/android/remote_host.py {state}/host.json'
 private(state/'sshd_config',f'''Port {port}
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
 with (state/'sshd.log').open('w') as log:
  sshd=subprocess.Popen(['/usr/sbin/sshd','-D','-e','-f',str(state/'sshd_config')],stdout=log,stderr=log)
  try:
   for _ in range(100):
    if sshd.poll() is not None:raise RuntimeError('Private SSH server exited')
    try:
     _,writer=await asyncio.open_connection('127.0.0.1',port);writer.close();await writer.wait_closed();break
    except OSError:await asyncio.sleep(.1)
   else:raise RuntimeError('Private SSH listener unavailable')
   yield {'remote_config':state/'client.json', 'remote_target':{'host_id':host_id,'host_key_sha256':fingerprint,'device_id':'phone'}}
  finally:
   if sshd.poll() is None:sshd.terminate();await asyncio.to_thread(sshd.wait,20)

@contextlib.asynccontextmanager
async def remote_fixture(package='com.android.settings',apk=None,ready_text=None):
 async with usb_fixture(package,apk,ready_text) as fixture:
  async with ssh_host_fixture(fixture['state']/'ssh',fixture['address'],fixture['serial'],package) as remote:
   fixture.update(remote)
   yield fixture
