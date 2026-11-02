#!/usr/bin/env python3
"""Read-only host diagnostic via API/MCP/CLI plus real Cua/Go regression."""
import json,os,secrets,socket,subprocess,time,uuid
from client import ROOT,call

def main():
 state=ROOT/'work'/('host-check-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 token=secrets.token_hex(32);tokens=state/'principals.json';tokens.write_text(json.dumps({token:'agent'}));tokens.chmod(0o600)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}'
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=endpoint
 binary=str(ROOT/'work/workflow-host-check');log=(state/'service.log').open('w')
 process=subprocess.Popen([binary,'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
 report={'state':str(state),'scope':'macOS Cua app-daemon preflight; no native desktop execution claim'}
 try:
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');break
   except Exception:
    if process.poll() is not None:raise RuntimeError('Private service exited')
    time.sleep(.1)
  owner=os.environ['WORKFLOW_TOKEN']
  r=call('host.check');assert r['read_only'] and r['driver_status']=='ready' and not r['native_desktop_adapter'] and not r['app_daemon_permissions']['capture_verified'],r
  report['api']=r
  os.environ['WORKFLOW_TOKEN']=token
  try:call('host.check')
  except RuntimeError as e:assert 'owner required' in str(e);report['delegated_probe_refused']=True
  else:raise AssertionError('Delegated host probe admitted')
  os.environ['WORKFLOW_TOKEN']=owner
  try:call('host.check',prompt=True)
  except RuntimeError as e:assert 'takes no arguments' in str(e);report['prompt_argument_refused']=True
  else:raise AssertionError('Prompt parameter admitted')
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'host_check','arguments':{}}}
  reply=json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True).stdout)['result']
  assert not reply.get('isError'),reply
  report['mcp']=json.loads(reply['content'][0]['text'])
  report['cli']=json.loads(subprocess.run([binary,'call','--state',str(state),'--url',endpoint,'host.check'],input='{}',capture_output=True,text=True,check=True).stdout)
  assert report['mcp']['driver_version']==report['cli']['driver_version']==r['driver_version']
  print('Host API/MCP/CLI and owner boundary passed; running real Cua/Go regression',flush=True)
  subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'scripts/verify_fixture.py'),'--broker','--output',str(ROOT/'outputs/host-check-browser-regression.json')],check=True)
  report['browser_go_regression']='passed'
  report['status']='passed'
 finally:
  process.terminate()
  try:process.wait(timeout=45)
  except subprocess.TimeoutExpired:process.kill();process.wait();report['forced_shutdown']=True
  log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/host-check-interfaces.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'report':'outputs/host-check-interfaces.json'}))
if __name__=='__main__':main()
