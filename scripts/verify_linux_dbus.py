#!/usr/bin/env python3
"""Controlled Cua Linux D-Bus capture through public API/MCP/CLI.
Fixture setup and process absence checks use fixed Cua guest exec; all UI input
and observations use the product's bound Cua desktop interface.
"""
import base64,datetime,hashlib,json,os,secrets,socket,subprocess,time,uuid
from client import ROOT,call
from linux_verification import space_name

def main():
 state=ROOT/'work'/('linux-dbus-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 limited=secrets.token_hex(32);(state/'principals.json').write_text(json.dumps({limited:'limited'}));(state/'principals.json').chmod(0o600)
 binary=os.environ.get('WORKFLOW_TEST_BINARY',str(ROOT/'work/linux-example-dbus'))
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']}
 env={**os.environ,'CUA_HOME':str(ROOT/'work/cua-spaces'),'CUA_TELEMETRY':'0'}
 def guest(program):
  return subprocess.run([str(ROOT/'work/cua-cli/bin/cua'),'sb','exec','-i','--embedded','--state-dir',str(ROOT/'work/cua-spaces/sandboxes'),space_name(),'--','python3','-u','-c',program],input='',capture_output=True,text=True,env=env,check=True,timeout=30).stdout
 fixture=(ROOT/'examples/linuxdbus/app.py').read_bytes();encoded=base64.b64encode(fixture).decode()
 setup="""import base64,pathlib,subprocess,time,json
from gi.repository import Gio,GLib
p=pathlib.Path('/tmp/workflow-dbus-fixture.py');source=base64.b64decode('%s')
b=Gio.bus_get_sync(Gio.BusType.SESSION,None)
def pid():return b.call_sync('org.freedesktop.DBus','/org/freedesktop/DBus','org.freedesktop.DBus','GetConnectionUnixProcessID',GLib.Variant('(s)',('org.workflow.EvidenceFixture',)),GLib.VariantType.new('(u)'),Gio.DBusCallFlags.NONE,3000,None).unpack()[0]
try:n=pid()
except GLib.Error:
 p.write_bytes(source)
 log=open('/tmp/workflow-dbus-fixture.log','ab')
 subprocess.Popen(['python3',str(p)],stdin=subprocess.DEVNULL,stdout=log,stderr=log,start_new_session=True)
 for _ in range(40):
  try:n=pid();break
  except GLib.Error:time.sleep(.1)
 else:raise RuntimeError('fixture not ready')
assert p.read_bytes()==source,'existing fixture source differs'
assert str(p).encode() in pathlib.Path('/proc/%%d/cmdline'%%n).read_bytes(),'unexpected fixture process'
print(json.dumps({'pid':n,'boot_id':pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()}))
"""%encoded
 fixture_binding=json.loads(guest(setup))
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';os.environ['WORKFLOW_URL']=endpoint
 log=(state/'service.log').open('w');process=None;run=None
 report={'timestamp':datetime.datetime.now(datetime.timezone.utc).isoformat(),'controlled_fixture':True,'fixture_sha256':hashlib.sha256(fixture).hexdigest(),'state_directory':str(state),'checks':{},'fixture_binding':fixture_binding}
 checks=report['checks']
 def launch():
  nonlocal process
  process=subprocess.Popen([binary,'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--spaces-cua',str(ROOT/'work/cua-cli/bin/cua'),'--spaces-home',str(ROOT/'work/cua-spaces'),'--spaces-state',str(ROOT/'work/cua-spaces/sandboxes')],stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:
    if process.poll() is not None:raise RuntimeError('service exited')
    time.sleep(.1)
  raise RuntimeError('service not ready')
 def api(op,**args):return call(op,account_id='native',**args)
 def action(tool,**args):return api('capture.action',run_id=run,tool=tool,arguments=args)
 def snapshot():return action('desktop_snapshot')['result']
 def control(name,verb,value=None):
  snap=snapshot();nodes=[n for n in snap['nodes'] if n['name']==name];assert len(nodes)==1,nodes
  args={'snapshot_id':snap['snapshot_id'],'ref':nodes[0]['id'],'action':verb}
  if value is not None:args['value']=value
  return action('desktop_act',**args)
 try:
  launch();owner=os.environ['WORKFLOW_TOKEN']
  call('environment.put',id='desktop',kind='linux-space',space={'name':space_name(),'window_title':'Workflow D-Bus Catalog'},linux_dbus=True)
  call('account.put',id='native',environment_id='desktop',principals=['limited'],grants={'limited':['evidence.search']})
  started=api('capture.start');run=started['run_id'];assert started['capabilities']['linux_dbus'];assert started['binding']['process_id']==fixture_binding['pid']
  report['run_id']=run;report['binding']=started['binding']
  visible=[]
  for query,total in [('blue',19),('red',3),('private-query-'+uuid.uuid4().hex[:8],0)]:
   control('Search products','set_value',query);clicked=control('Lookup','press')
   for _ in range(30):
    snap=snapshot();value=next(n['value'] for n in snap['nodes'] if n['name']=='Result')
    try:result=json.loads(value)
    except ValueError:result={}
    if result.get('query')==query:break
    time.sleep(.1)
   assert result.get('query')==query and result.get('total_stock')==total,result
   visible.append({'query':query,'result':result,'action_id':clicked['action_id']})
  events=api('evidence.search',run_id=run,kind='linux.dbus.message',limit=200)['events'];assert len(events)>=6,events
  bound=api('evidence.search',run_id=run,kind='linux.dbus.bound',limit=10)['events'];assert len(bound)==1,bound
  report['collector_binding']=bound[0]['data']
  raw={ev['id']:json.loads(api('evidence.artifact',event_ref=run+'/'+ev['id'])['text']) for ev in events}
  matched=[]
  for expected in visible:
   requests=[ev for ev in events if raw[ev['id']].get('type')=='method_call' and raw[ev['id']].get('member')=='Lookup' and raw[ev['id']].get('payload',{}).get('data')==[expected['query']]]
   assert len(requests)==1,requests
   request=requests[0]
   replies=[ev for ev in events if ev['request_id']==request['request_id'] and ev['data']['message_type']=='method_return']
   assert len(replies)==1,replies
   reply=replies[0];assert reply['data']['request_evidence_ref']==run+'/'+request['id']
   assert json.loads(raw[reply['id']]['payload']['data'][0])==expected['result']
   matched.append({'request':run+'/'+request['id'],'reply':run+'/'+reply['id'],'request_id':request['request_id'],'total_stock':expected['result']['total_stock']})
  checks['three_cua_results_match_protected_ipc_replies']=True;report['pairs']=matched
  ordinary=json.dumps(events)
  assert visible[-1]['query'] not in ordinary and 'total_stock' not in ordinary and 'org.workflow.EvidenceFixture' not in ordinary
  assert all(link['status']=='inferred' for ev in events for link in ev.get('links',[]))
  assert all(ev['process_id']==fixture_binding['pid'] and ev['session_id']==fixture_binding['boot_id'] and ev['clock']['uncertainty_ms']==-1 for ev in events)
  checks['ordinary_evidence_redacted_and_scoped']=True
  os.environ['WORKFLOW_TOKEN']=limited
  assert api('evidence.search',run_id=run,kind='linux.dbus.message',limit=200)['events']
  try:api('evidence.artifact',event_ref=matched[0]['request'])
  except RuntimeError:checks['artifact_grant_required']=True
  else:raise AssertionError('ungranted raw payload admitted')
  os.environ['WORKFLOW_TOKEN']=owner
  stopped=api('capture.stop',run_id=run);assert stopped['state']=='completed',stopped
  assert stopped['coverage']['modules']['linux-dbus']=='enabled' and not stopped['coverage'].get('missing'),stopped
  report['coverage']=stopped['coverage'];checks['normal_drain_complete']=True;finished_run=run;run=None
  exported=subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'integrations/bench_export.py'),'--account','native','--run',finished_run,'--url',endpoint,'--token-file',str(state/'owner.token'),'--include-images','--output',str(state/'bench-export')],capture_output=True,text=True,check=True,timeout=90)
  report['bench']=json.loads(exported.stdout);assert report['bench']['image_pixels_roundtrip_verified'];checks['bench_export_with_images']=True
  pids=[bound[0]['data']['helper_pid'],bound[0]['data']['monitor_pid']]
  absent=json.loads(guest('import os,json\nprint(json.dumps({str(p):os.path.exists("/proc/"+str(p)) for p in '+repr(pids)+'}))'))
  assert not any(absent.values()),absent;checks['guest_helper_and_monitor_exited']=True
  ownership=json.loads((state/'state.json').read_text())['space_ownership'][finished_run];assert len(ownership['observers'])==1
  checks['observer_ownership_persisted']=True
  process.terminate();process.wait(timeout=45);launch()
  assert api('capture.get',run_id=finished_run)['state']=='completed';checks['restart_preserves_completed_capture']=True
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'evidence_artifact','arguments':{'account_id':'native','event_ref':matched[0]['request']}}}
  result=json.loads(subprocess.run([binary,'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',text=True,capture_output=True,check=True).stdout)['result'];assert not result.get('isError'),result
  artifact=json.loads(result['content'][0]['text']);assert json.loads(artifact['text'])['member']=='Lookup'
  cli=json.loads(subprocess.run([binary,'call','--state',str(state),'--url',endpoint,'evidence.search'],input=json.dumps({'account_id':'native','run_id':finished_run,'request_id':matched[0]['request_id'],'limit':20}),text=True,capture_output=True,check=True).stdout)
  assert len(cli['events'])==2,cli;checks['mcp_raw_and_cli_protocol_query']=True
  # A main-process exit invalidates the original binding; do not silently
  # follow a replacement process even if it owns the same well-known name.
  run=api('capture.start')['run_id'];failed_run=run
  before=api('evidence.search',run_id=run,kind='linux.dbus.bound',limit=10)['events'][0]
  guest("import os,signal,pathlib\np="+str(fixture_binding['pid'])+"\nassert b'/tmp/workflow-dbus-fixture.py' in pathlib.Path('/proc/%d/cmdline'%p).read_bytes()\nos.kill(p,signal.SIGTERM)\n")
  for _ in range(150):
   ended=api('capture.get',run_id=failed_run)
   if ended['state'] not in ['starting','running','stopping']:break
   time.sleep(.1)
  assert ended['state']=='interrupted' and not ended.get('cleanup_error'),ended
  assert ended['coverage']['modules']['linux-dbus']=='failed' and ended['coverage']['missing']['linux-dbus.monitor_failed']>=1,ended
  run=None;checks['bound_process_exit_interrupts_capture']=True
  report['process_exit_capture']=ended
  replacement=json.loads(guest(setup));assert replacement['pid']!=fixture_binding['pid'];checks['fixture_recreated_as_new_process']=True
  report['replacement_fixture']=replacement
  run=api('capture.start')['run_id'];assert api('capture.get',run_id=run)['process_id']==replacement['pid']
  ended=api('capture.stop',run_id=run);assert ended['state']=='completed',ended;run=None
  checks['fresh_capture_required_after_restart']=True
  # Separate private states exercise immutable opt-in and unsupported apps.
  process.terminate();process.wait(timeout=45)
  state=ROOT/'work'/('linux-dbus-no-bus-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700);launch()
  report['negative_state_directory']=str(state)
  call('environment.put',id='desktop',kind='linux-space',space={'name':space_name(),'window_title':'CUA Fixture Form'},linux_dbus=True)
  call('account.put',id='native',environment_id='desktop')
  try:api('capture.start')
  except RuntimeError:checks['app_without_session_bus_refused']=True
  else:raise AssertionError('claimed D-Bus coverage for disconnected app')
  records=json.loads((state/'state.json').read_text())['captures'];assert len(records)==1
  failed=next(iter(records.values()));assert failed['state']=='failed' and not failed.get('cleanup_error'),failed
  assert failed['coverage']['modules']['linux-dbus']=='failed';report['no_bus_capture']=failed
  process.terminate();process.wait(timeout=45)
  state=ROOT/'work'/('linux-dbus-disabled-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700);launch()
  call('environment.put',id='desktop',kind='linux-space',space={'name':space_name(),'window_title':'Workflow D-Bus Catalog'})
  call('account.put',id='native',environment_id='desktop')
  run=api('capture.start')['run_id'];control('Search products','set_value','blue');control('Lookup','press');snapshot()
  assert not api('evidence.search',run_id=run,kind='linux.dbus.message',limit=10)['events']
  ended=api('capture.stop',run_id=run);assert ended['state']=='completed' and ended['coverage']['modules']['linux-dbus']=='disabled',ended
  run=None;checks['opt_out_does_not_observe_ipc']=True
  report['all_checks_passed']=True
 finally:
  if run:
   try:api('capture.stop',run_id=run)
   except Exception:pass
  if process and process.poll() is None:process.terminate();process.wait(timeout=45)
  log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/linux-dbus-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps(report,indent=2))
if __name__=='__main__':main()
