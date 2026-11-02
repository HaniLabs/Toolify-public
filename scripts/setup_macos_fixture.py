#!/usr/bin/env python3
"""Build/register the controlled AppKit fixture and launch it through Cua.
No permissions are changed. Existing fixture binaries require a matching build
receipt so reruns do not overwrite a live app or silently adopt another build.
"""
import argparse,hashlib,json,os,pathlib,plistlib,select,signal,subprocess,time,uuid
ROOT=pathlib.Path(__file__).resolve().parent.parent

def main():
 parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--workflow',action='store_true',help='Build a separate fixture bundle for the public saved-workflow account');parser.add_argument('--logs',action='store_true',help='Build a separate instrumented fixture for unified-log verification');parser.add_argument('--appleevents',action='store_true',help='Build the separate read-only Apple Event catalog fixture');parser.add_argument("--text-outcomes",action="store_true",help="Build a separate ordinary-label outcome fixture");parser.add_argument("--processes",action="store_true",help="Build a separate app with a catalog helper process");args=parser.parse_args()
 assert sum([args.logs,args.workflow,args.appleevents,args.text_outcomes,args.processes])<=1,'Choose one fixture variant'
 name='WorkflowNativeProcessFixture' if args.processes else 'WorkflowNativeTextFixture' if args.text_outcomes else 'WorkflowNativeAppleEventFixture' if args.appleevents else 'WorkflowNativeLogFixture' if args.logs else ('WorkflowNativeWorkflowFixture' if args.workflow else 'WorkflowNativeFixture')
 bundle='org.workflow.NativeProcessFixture' if args.processes else 'org.workflow.NativeTextFixture' if args.text_outcomes else 'org.workflow.NativeAppleEventFixture' if args.appleevents else 'org.workflow.NativeLogFixture' if args.logs else ('org.workflow.NativeWorkflowFixture' if args.workflow else 'org.workflow.NativeFixture')
 folder=ROOT/('work/macos-processes' if args.processes else 'work/macos-text-outcomes' if args.text_outcomes else 'work/macos-appleevents' if args.appleevents else 'work/macos-logs' if args.logs else ('work/macos-workflows' if args.workflow else 'work/macos'));folder.mkdir(parents=True,exist_ok=True)
 app=folder/(name+'.app');binary=app/'Contents/MacOS'/name
 source=ROOT/('examples/macos/process_app.swift' if args.processes else 'examples/macos/text_app.swift' if args.text_outcomes else 'examples/macos/appleevent_app.swift' if args.appleevents else 'examples/macos/log_app.swift' if args.logs else 'examples/macos/app.swift');receipt=folder/'fixture-build.json'
 source_hash=hashlib.sha256(source.read_bytes()).hexdigest()
 if binary.exists():
  old=json.loads(receipt.read_text())
  assert old['source_sha256']==source_hash and old['binary_sha256']==hashlib.sha256(binary.read_bytes()).hexdigest(),'Fixture differs from recorded build; stop the controlled app before rebuilding separately'
 else:
  binary.parent.mkdir(parents=True,exist_ok=True)
  subprocess.run(['xcrun','swiftc',*(['-D','WORKFLOW_LOGS'] if args.logs else []),str(source),'-o',str(binary)],check=True)
  (app/'Contents/Info.plist').write_bytes(plistlib.dumps({'CFBundleIdentifier':bundle,'CFBundleName':name,'CFBundleExecutable':name,'CFBundlePackageType':'APPL','CFBundleVersion':'1','NSHighResolutionCapable':True}))
  if args.appleevents:
   definition=ROOT/'examples/macos/catalog.sdef';resources=app/'Contents/Resources';resources.mkdir(parents=True,exist_ok=True);(resources/'catalog.sdef').write_bytes(definition.read_bytes())
   plist=plistlib.loads((app/'Contents/Info.plist').read_bytes());plist.update({'NSAppleScriptEnabled':True,'OSAScriptingDefinition':'catalog.sdef'});(app/'Contents/Info.plist').write_bytes(plistlib.dumps(plist))
  subprocess.run(['codesign','--force','--sign','-',str(app)],check=True)
  receipt.write_text(json.dumps({'source_sha256':source_hash,'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest()},indent=2)+'\n')
 if args.appleevents:
  assert (app/'Contents/Resources/catalog.sdef').read_bytes()==(ROOT/'examples/macos/catalog.sdef').read_bytes(),'Fixture scripting definition differs; rebuild separately after stopping app'
 subprocess.run(['/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister','-f',str(app)],check=True)
 socket=pathlib.Path.home()/'Library/Caches/cua-driver/cua-driver.sock'
 assert socket.is_socket(),'An existing CuaDriver app daemon is required'
 log=(folder/'setup.log').open('w');label='workflow-fixture-'+uuid.uuid4().hex[:8]
 p=subprocess.Popen([str(ROOT/'work/venv/bin/cua-driver'),'mcp','--socket',str(socket)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=log,text=True,bufsize=1,start_new_session=True)
 seq=0
 def rpc(method,params):
  nonlocal seq
  seq+=1;p.stdin.write(json.dumps({'jsonrpc':'2.0','id':seq,'method':method,'params':params})+'\n');p.stdin.flush()
  deadline=time.monotonic()+30
  while time.monotonic()<deadline:
   if not select.select([p.stdout],[],[],1)[0]:continue
   line=p.stdout.readline()
   if not line:raise RuntimeError('Cua proxy exited')
   r=json.loads(line)
   if r.get('id')==seq:
    assert 'error' not in r,r
    return r['result']
  raise RuntimeError('Cua setup call timed out')
 def call(tool,**args):
  r=rpc('tools/call',{'name':tool,'arguments':{'session':label,**args}});assert not r.get('isError'),r
  return r['structuredContent']
 try:
  init=rpc('initialize',{'protocolVersion':'2025-06-18','capabilities':{},'clientInfo':{'name':'workflow-fixture-setup','version':'0.1'}});assert init['serverInfo']['version']=='0.37.0'
  launch=call('launch_app',bundle_id=bundle)
  assert launch['bundle_id']==bundle and launch['pid']>1,launch
  for _ in range(50):
   rows=call('list_windows',pid=launch['pid'])['windows'];matches=[r for r in rows if r.get('title')=='Workflow Native Catalog']
   if len(matches)==1:break
   time.sleep(.1)
  assert len(matches)==1,rows
  print(json.dumps({'app':str(app),'bundle_id':bundle,'pid':launch['pid'],'window_id':matches[0]['window_id'],'source_sha256':source_hash,'preserved_on_exit':True},indent=2))
 finally:
  try:
   ended=call('end_session');assert ended.get('active') is False,ended
  finally:
   p.stdin.close()
   try:p.wait(timeout=5)
   except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait();raise RuntimeError('Fixture proxy required forced stop')
   log.close()
if __name__=='__main__':main()
