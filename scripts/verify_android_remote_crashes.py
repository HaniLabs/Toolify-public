#!/usr/bin/env python3
"""Actual SSH/coordinator crash boundaries, no Android device access."""
import asyncio,json,os,uuid
from android_remote_fixture import ROOT,ssh_host_fixture

async def main():
 state=ROOT/'work'/('remote-crash-host-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 requests=[]
 async def reject(reader,writer):
  try:
   n=int(await reader.readexactly(4),16);command=await reader.readexactly(n)
   requests.append(command.decode());assert command==b'host:devices-l'
   reason=b'fixture has no devices';writer.write(b'FAIL'+f'{len(reason):04x}'.encode()+reason);await writer.drain()
  finally:writer.close();await writer.wait_closed()
 server=await asyncio.start_server(reject,'127.0.0.1',0)
 try:
  address='127.0.0.1:'+str(server.sockets[0].getsockname()[1])
  async with ssh_host_fixture(state/'ssh',address,'crash-fixture-'+uuid.uuid4().hex) as host:
   env=dict(os.environ,WORKFLOW_TEST_REMOTE_CRASH='1',WORKFLOW_REMOTE_CRASH_CONFIG=str(host['remote_config']))
   with (ROOT/'outputs/android-remote-crash-process.txt').open('w') as log:
    p=await asyncio.create_subprocess_exec(str(ROOT/'work/remote-crash-tests'),'-test.run=^TestRemoteAndroidRealCrashRecovery$','-test.v',env=env,cwd=ROOT/'internal/service',stdout=log,stderr=log)
    try:code=await asyncio.wait_for(p.wait(),240)
    finally:
     if p.returncode is None:p.kill();await p.wait()
   assert code==0,'Crash verifier failed; inspect protected child logs and process report'
   report=json.loads((ROOT/'outputs/android-remote-crash-checks.json').read_text())
   assert requests==['host:devices-l','host:devices-l'],requests
   report['adb_requests']=requests;report['device_commands_issued']=False;report['ssh_forced_command']=True
   (ROOT/'outputs/android-remote-crash-checks.json').write_text(json.dumps(report,indent=2)+'\n')
   print(json.dumps({'passed':True,'crash_boundaries':len(report['cases']),'device_commands_issued':False}))
 finally:server.close();await server.wait_closed()

if __name__=='__main__':asyncio.run(main())
