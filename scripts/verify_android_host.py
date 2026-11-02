#!/usr/bin/env python3
"""Private ADB server host inventory, product boundaries, and Cua/Go regression.
No USB device is selected; a random --one-device selector excludes real USB
hardware from this test server. This does not validate physical interaction.
"""
import datetime,json,os,pathlib,secrets,socket,subprocess,time,uuid,urllib.request,urllib.error
from client import ROOT,call

def port():
 with socket.socket() as s:
  s.bind(('127.0.0.1',0));return s.getsockname()[1]

def main():
 state=ROOT/'work'/('android-host-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 adb_home=state/'adb-home';adb_home.mkdir(mode=0o700)
 owner=secrets.token_hex(32);reader=secrets.token_hex(32)
 for name,text in [('owner.token',owner+'\n'),('principals.json',json.dumps({reader:'reader'}))]:
  p=state/name;p.write_text(text);p.chmod(0o600)
 adb=ROOT/'work/android/sdk/platform-tools/adb';binary=ROOT/'work/workflow-android-host'
 adb_port=port();service_port=port();address=f'127.0.0.1:{adb_port}';endpoint=f'http://127.0.0.1:{service_port}'
 service=None;server=None;log=(state/'service.log').open('w');adb_log=(state/'adb.log').open('w')
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']}
 os.environ['WORKFLOW_URL']=endpoint;os.environ['WORKFLOW_TOKEN']=owner
 report={'checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'scope':'Real private ADB host-only empty inventory; product API/MCP/CLI; no USB or remote device validation','checks':{},'private_state':str(state)};checks=report['checks']
 try:
  service=subprocess.Popen([str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{service_port}','--android-adb-address',address,'--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
  for _ in range(100):
   try:call('capabilities');break
   except Exception:
    if service.poll() is not None:raise RuntimeError('private service exited')
    time.sleep(.1)
  else:raise RuntimeError('service not ready')
  before=call('android.host.check');assert before['status']=='unavailable' and not before['devices'];checks['absent_server_no_implicit_start']=True
  adb_env=dict(os.environ,ANDROID_USER_HOME=str(adb_home),ADB_MDNS_AUTO_CONNECT='0')
  server=subprocess.Popen([str(adb),'-L',f'tcp:localhost:{adb_port}','--one-device','workflow-inventory-nonexistent-'+uuid.uuid4().hex,'server','nodaemon'],stdout=adb_log,stderr=adb_log,env=adb_env)
  for _ in range(100):
   observed=call('android.host.check')
   if observed['status']=='observed':break
   if server.poll() is not None:raise RuntimeError('private ADB server exited')
   time.sleep(.1)
  else:raise RuntimeError('private ADB inventory unavailable')
  assert observed['server_version']==41 and observed['devices']==[],observed
  report['inventory']=observed;report['adb_version']=subprocess.check_output([str(adb),'version'],text=True).splitlines()[:2]
  checks['real_adb_empty_inventory']=True
  cli=subprocess.run([str(binary),'call','--state',str(state),'--url',endpoint,'android.host.check'],input='{}',text=True,capture_output=True,check=True)
  assert json.loads(cli.stdout)['status']=='observed';checks['cli']=True
  req={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'android_host_check','arguments':{}}}
  mcp=subprocess.run([str(binary),'mcp','--state',str(state),'--url',endpoint],input=json.dumps(req)+'\n',text=True,capture_output=True,check=True)
  result=json.loads(mcp.stdout)['result'];assert not result.get('isError');assert json.loads(result['content'][0]['text'])['status']=='observed';checks['mcp']=True
  os.environ['WORKFLOW_TOKEN']=reader
  try:call('android.host.check');raise AssertionError('reader accepted')
  except RuntimeError as e:assert 'owner required' in str(e)
  os.environ['WORKFLOW_TOKEN']=owner
  try:call('android.host.check',address=address);raise AssertionError('override accepted')
  except RuntimeError as e:assert 'takes no arguments' in str(e)
  checks['owner_and_fixed_address_boundaries']=True
  server.terminate();server.wait(timeout=15)
  after=call('android.host.check');assert after['status']=='unavailable' and not after['devices'];checks['server_exit_no_cached_inventory_or_restart']=True
  invalid=subprocess.run([str(binary),'serve','--state',str(state/'invalid'),'--android-adb-address','192.0.2.1:5037'],capture_output=True,text=True)
  assert invalid.returncode!=0 and 'literal loopback' in invalid.stderr and not (state/'invalid').exists();checks['remote_config_refused_before_state_creation']=True
  print('ADB host inventory and product boundaries passed; running Cua/Go regression',flush=True)
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/android-host-browser-regression.json')],check=True)
  checks['fresh_cua_go_broker_regression']=True
  report['status']='passed'
 finally:
  for p in [service,server]:
   if p and p.poll() is None:p.terminate();p.wait(timeout=45)
  log.close();adb_log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/android-host-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report.get('status'),'checks':len(checks)}))
if __name__=='__main__':main()
