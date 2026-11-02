#!/usr/bin/env python3
"""Configured stopped Cua Space diagnostic and product refusal; never boot/delete VM.
The positive running/Driver path is covered by unit fixtures, not this host check.
"""
import datetime,hashlib,json,os,secrets,socket,subprocess,time,uuid
from client import ROOT,call
from linux_verification import space_name, space_paths


def main():
 configured_space=space_name()
 state=ROOT/'work'/('space-readiness-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 binary=ROOT/'work/workflow-space-check'; owner=secrets.token_hex(32); reader=secrets.token_hex(32)
 for name,value in [('owner.token',owner+'\n'),('principals.json',json.dumps({reader:'reader'}))]:
  p=state/name;p.write_text(value);p.chmod(0o600)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}'
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ.update(WORKFLOW_URL=endpoint,WORKFLOW_TOKEN=owner)
 space_home=ROOT/'work/cua-spaces';space_dir,sandbox_record=space_paths(configured_space,space_home)
 files=['.state/state.json','.state/owner.token','work/workflow',str(space_dir/'disk.qcow2'),str(space_dir/'efivars.qcow2'),str(space_dir/'state.json'),str(sandbox_record)]
 before={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in files}
 protected_commands={'work/workflow','/Applications/CuaDriver.app/Contents/MacOS/cua-driver','work/cua-cli/bin/cua',str(ROOT/'work/macos-appleevents/WorkflowNativeAppleEventFixture.app/Contents/MacOS/WorkflowNativeAppleEventFixture')}
 inventory=subprocess.check_output(['ps','-axo','pid=,lstart=,comm='],text=True)
 protected=[line.split(None,6) for line in inventory.splitlines() if len(line.split(None,6))==7 and line.split(None,6)[6] in protected_commands]
 assert {row[6] for row in protected}==protected_commands,'expected shared processes must be live before verification'
 pids=','.join(row[0] for row in protected)
 processes=subprocess.check_output(['ps','-p',pids,'-o','pid=,lstart=,comm='],text=True)
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','scope':'Configured stopped local QEMU test Space; product API/MCP/CLI, refusal and preservation. Does not verify a running guest or recovery.','checks':{},'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'private_state':str(state)};checks=report['checks']
 service=None;log=(state/'service.log').open('w')
 def launch():
  nonlocal service
  service=subprocess.Popen([str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--spaces-cua',str(ROOT/'work/cua-cli/bin/cua'),'--spaces-home',str(ROOT/'work/cua-spaces'),'--spaces-state',str(ROOT/'work/cua-spaces/sandboxes')],stdout=log,stderr=log)
  for _ in range(100):
   try:call('capabilities');return
   except Exception:
    if service.poll() is not None:raise RuntimeError('private service exited')
    time.sleep(.1)
  raise RuntimeError('service not ready')
 def reject(op,**args):
  try:call(op,**args)
  except RuntimeError as e:return str(e)
  raise AssertionError('unexpected admission '+op)
 def check(r):
  assert r['status']=='observed' and r['runtime_state']=='stopped' and r['reason']=='runtime_stopped',r
  assert not r['runtime_ready'] and not r['driver_attested'] and r['cli_version']=='0.7.0',r
 try:
  launch()
  call('environment.put',id='linux',kind='linux-space',space={'name':space_name(),'window_title':'CUA Fixture Form'})
  call('account.put',id='linux',environment_id='linux')
  r=call('space.check',environment_id='linux');check(r);report['readiness']=r;checks['actual_stopped_space']=True
  raw=json.loads(sandbox_record.read_text());assert raw['status']=='running';checks['live_query_over_stale_running_record']=True
  encoded=json.dumps(r);assert str(ROOT) not in encoded and 'env_token' not in encoded and raw['env_token'] not in encoded;checks['private_runtime_fields_withheld']=True
  os.environ['WORKFLOW_TOKEN']=reader;assert 'owner required' in reject('space.check',environment_id='linux');os.environ['WORKFLOW_TOKEN']=owner
  assert 'requires only' in reject('space.check',environment_id='linux',name='local:other');checks['owner_and_target_boundaries']=True
  cli=json.loads(subprocess.check_output([str(binary),'call','--state',str(state),'--url',endpoint,'space.check'],input=json.dumps({'environment_id':'linux'}),text=True));check(cli);checks['cli']=True
  req={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'space_check','arguments':{'environment_id':'linux'}}}
  mcp=json.loads(subprocess.check_output([str(binary),'mcp','--state',str(state),'--url',endpoint],input=json.dumps(req)+'\n',text=True))['result'];assert not mcp.get('isError');check(json.loads(mcp['content'][0]['text']));checks['mcp']=True
  assert json.loads((state/'state.json').read_text()).get('captures',{})=={};checks['diagnostic_does_not_create_capture']=True
  for _ in range(2):assert 'runtime_stopped' in reject('capture.start',account_id='linux')
  stored=json.loads((state/'state.json').read_text());records=stored['captures'];assert len(records)==2
  assert not stored.get('space_ownership');checks['failed_preflight_no_private_mcp_ownership']=True
  assert all(r['state']=='failed' and not r.get('cleanup_error') for r in records.values())
  checks['repeated_capture_refusal_without_cleanup_fence']=True
  call('environment.put',id='missing',kind='linux-space',space={'name':'local:readiness-missing-'+uuid.uuid4().hex[:10],'window_title':'Never opened'})
  missing=call('space.check',environment_id='missing');assert missing['status']=='unavailable' and missing['runtime_state']=='unknown';checks['missing_space_not_misreported_stopped']=True
  service.terminate();service.wait(timeout=45);launch();check(call('space.check',environment_id='linux'));checks['restart_requeries_runtime']=True
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--broker','--output',str(ROOT/'outputs/space-readiness-browser.json')],check=True)
  checks['fresh_cua_browser_go_regression']=True
  report['status']='passed'
 finally:
  if service and service.poll() is None:service.terminate();service.wait(timeout=45)
  log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  report['preserved_files']={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest()==h for f,h in before.items()}
  report['shared_processes_preserved']=subprocess.check_output(['ps','-p',pids,'-o','pid=,lstart=,comm='],text=True)==processes
  if not all(report['preserved_files'].values()) or not report['shared_processes_preserved']:report['status']='failed'
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat()
  (ROOT/'outputs/space-readiness-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed',report
 print(json.dumps({'status':report['status'],'checks':len(checks),'shared_preservation':report['shared_processes_preserved']}))

if __name__=='__main__':main()
