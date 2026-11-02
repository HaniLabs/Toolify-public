#!/usr/bin/env python3
"""Owner-invoked real USB readiness check; never unlocks or modifies a setting.

Uses an existing host, or an explicitly requested private, exact-device ADB
server. Product attachment still never owns the server or device lifecycle.
Raw UI remains in the private test state; public reports omit serials and text.
"""
import argparse,asyncio,datetime,hashlib,json,os,pathlib,re,socket,subprocess,sys,uuid,xml.etree.ElementTree as ET
from verify_android_usb import Service
from client import ROOT
sys.path.insert(0,str(ROOT))
from integrations.android.attached_bridge import validate_serial
from integrations.android.attached_transport import endpoint
from integrations.android.local import WORK,listeners

async def main(args):
 os.umask(0o077)
 serial=args.serial_file.read_text().strip();validate_serial(serial)
 state=ROOT/'work'/('physical-check-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'status':'running','scope':('Owner-selected USB device: protected Settings Battery UI, read-only native Go comparisons and owned job/release; no authentication or arbitrary app proof' if args.verify_workflow else 'Owner-selected USB device: readiness, protected native observation, fixed battery read and local control release; no authentication or workflow proof'), 'binary_sha256':hashlib.sha256(args.binary.read_bytes()).hexdigest(),'serial_sha256':hashlib.sha256(serial.encode()).hexdigest(),'private_state':str(state),'checks':{},'physical_workflow_verified':False}
 checks=report['checks'];server=None;host_log=None;s=None;run=None
 try:
  address=args.adb_address
  if args.private_adb:
   with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
   address=f'127.0.0.1:{port}';host_log=(state/'adb.log').open('w')
   server=subprocess.Popen([str(WORK/'sdk/platform-tools/adb'),'-L',f'tcp:localhost:{port}','--one-device',serial,'server','nodaemon'],stdout=host_log,stderr=host_log,env=dict(os.environ,ANDROID_USER_HOME=str(WORK/'user'),ADB_MDNS_AUTO_CONNECT=''))
  endpoint(address)
  s=Service(state/'product',address,binary=args.binary,request_timeout=395);await s.start()
  for _ in range(80):
   host=await s.call('android.host.check')
   if host.get('status')=='observed':break
   if server and server.poll() is not None:raise RuntimeError('Owned ADB host exited')
   await asyncio.sleep(.1)
  else:raise RuntimeError('Configured existing host unavailable')
  if server:report['private_host_listeners']=listeners(server.pid)
  # Let the product enforce exact authorized USB metadata and per-command boot binding.
  await s.call('environment.put',id='phone',kind='android-usb',android_package='com.android.settings',android_usb_serial=serial,android_shared_device_assurance=True,native_operations=['android.battery.read'])
  await s.call('account.put',id='phone',environment_id='phone',principals=[])
  async def call(op,**kw):return await s.call(op,account_id='phone',**kw)
  started=await call('capture.start');run=started['run_id'];assert started['binding']['serial']==serial and not started['binding']['device_and_server_owned'];checks['exact_external_attachment']=True
  snapshot=await call('capture.action',run_id=run,tool='android_snapshot',arguments={})
  readiness=snapshot['result'].get('readiness',{});report['readiness']=readiness
  before,after=readiness.get('before',{}),readiness.get('after',{})
  checks['readiness_observed']=before.get('status')=='observed' and after.get('status')=='observed'
  blocked=not before.get('ready') or not after.get('ready')
  if blocked:
   assert not snapshot['result']['interaction_available'] and not snapshot['result']['snapshot_id'] and snapshot['result']['nodes']==0
   checks['unready_snapshot_has_no_controls']=True
   # Refusal is verified on the fixed launch operation, before resolving or starting an activity.
   await s.reject('capture.action',account_id='phone',run_id=run,tool='android_launch',arguments={})
   checks['unready_launch_refused']=True
  elif args.open_settings:
   await call('capture.action',run_id=run,tool='android_launch',arguments={})
   snapshot=await call('capture.action',run_id=run,tool='android_snapshot',arguments={})
   checks['settings_ui_available']=snapshot['result']['interaction_available'] is True
  report['ui_outcome']=snapshot['evidence_ref'];report['configured_app_interactive']=snapshot['result']['interaction_available']
  # Protected evidence stays encrypted in this test service; do not export a phone screenshot.
  battery=await call('capture.action',run_id=run,tool='android_battery',arguments={})
  raw=await call('evidence.artifact',event_ref=battery['artifacts'][0]);value=json.loads(raw['text'])
  report['battery']={k:value[k] for k in ['level','scale','status']};checks['fixed_battery_read']=0<=value['level']<=100 and value['scale']==100
  await call('capture.stop',run_id=run);capture=await call('capture.get',run_id=run);checks['capture_cleanup']=capture['state']=='completed' and not capture.get('cleanup_error');run=None
  if args.verify_workflow and not blocked:
   version=await call('workflow.create',name='physical-battery',mode='application-api',transport='native',read_only=True,timeout_seconds=15,allowed_origins=[],operations=['android.battery.read'],evidence=[battery['evidence_ref']],source=(ROOT/'examples/androidbattery/workflow.go').read_text())
   version=await call('workflow.build',version_id=version['id'])
   validation=await call('capture.start');run=validation['run_id']
   async def act(tool,**arguments):return await call('capture.action',run_id=run,tool=tool,arguments=arguments)
   async def observe():
    v=await act('android_snapshot')
    if not v['result']['interaction_available']:raise RuntimeError('Physical Settings controls unavailable; owner readiness or target observation required')
    raw=await call('evidence.artifact',event_ref=v['artifacts'][0]);return v,ET.fromstring(raw['text'])
   v,tree=await observe()
   if not any(n.get('text')=='Battery usage' for n in tree.iter('node')):
    nodes=[n for n in tree.iter('node') if n.get('text')=='Battery' and n.get('workflow-ref')]
    if len(nodes)!=1:raise RuntimeError('Physical Settings Battery entry not uniquely visible')
    await act('android_tap',snapshot_id=v['result']['snapshot_id'],ref=nodes[0].get('workflow-ref'))
    v,tree=await observe()
   labels={n.get('text') for n in tree.iter('node') if n.get('package')=='com.android.settings' and re.fullmatch(r'\s*[0-9]{1,3}\s*%\s*',n.get('text',''))}
   if len(labels)!=1 or not any(n.get('text')=='Battery usage' for n in tree.iter('node')):raise RuntimeError('Physical Battery UI projection unavailable')
   level=int(re.search(r'[0-9]+',next(iter(labels)))[0]);assert 0<=level<=100
   checks['physical_cua_battery_navigation_and_ui_percent']=True
   cases=[{'input':{'field':field},'expected':{'value':level if field=='percent' else level==100},'outcome_evidence':v['evidence_ref'],'native_outcome':'android.battery.'+field} for field in ['percent','full']]
   version=await call('workflow.validate',version_id=version['id'],cases=cases)
   assert version['validated'] and all(c['match'] for c in version['validation'])
   checks['fresh_physical_ui_go_comparisons']=True
   report['workflow']={'version_id':version['id'],'validation_run':run,'ui_percent':level,'comparisons':len(version['validation'])}
   await call('capture.stop',run_id=run);record=await call('capture.get',run_id=run);assert record['state']=='completed' and not record.get('cleanup_error');run=None
   job=await call('workflow.run',version_id=version['id'],input={'field':'percent'})
   for _ in range(1200):
    job=await call('job.get',job_id=job['id'])
    if job['state'] not in ('queued','running'):break
    await asyncio.sleep(.1)
   assert job['state']=='completed' and 0<=job['result']['output']['value']<=100
   record=await call('capture.get',run_id=job['capture_run_id']);assert record['state']=='completed' and not record.get('cleanup_error')
   report['workflow'].update(job_id=job['id'],job_percent=job['result']['output']['value'],job_capture=job['capture_run_id'])
   checks['physical_saved_go_job_and_cleanup']=True;report['physical_workflow_verified']=True
  # Re-admit without issuing device actions, proving local control was released.
  again=await call('capture.start');assert again['binding']['boot_id']==started['binding']['boot_id'];run=again['run_id'];await call('capture.stop',run_id=run);run=None
  again_record=await call('capture.get',run_id=again['run_id']);assert again_record['state']=='completed' and not again_record.get('cleanup_error')
  checks['same_boot_reattachment']=True
  host_after=await s.call('android.host.check');checks['external_host_retained']=host_after.get('status')=='observed'
  report['status']='needs-owner' if blocked and all(checks.values()) else 'passed' if all(checks.values()) else 'failed'
 except BaseException as error:
  report['status']='failed';report['failure_type']=type(error).__name__;raise
 finally:
  cleanup=[]
  if s:
   if run:
    try:await s.call('capture.stop',account_id='phone',run_id=run)
    except Exception:cleanup.append('capture stop failed')
   try:await s.stop()
   except Exception:cleanup.append('private service stop failed')
   s.log.close()
  if server and server.poll() is None:
   server.terminate()
   try:await asyncio.to_thread(server.wait,10)
   except Exception:cleanup.append('private ADB host stop failed')
  if host_log:host_log.close()
  if server:checks['private_host_exit']=server.poll() is not None
  if cleanup:report['status']='failed';report['cleanup_errors']=cleanup
  report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();args.output.write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'checks':checks,'report':str(args.output)}))
 if report['status']=='failed':raise RuntimeError('Physical verification failed; inspect its private state and public report')

if __name__=='__main__':
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--serial-file',type=pathlib.Path,required=True,help='Owner-selected USB serial in a local file')
 group=parser.add_mutually_exclusive_group(required=True);group.add_argument('--adb-address');group.add_argument('--private-adb',action='store_true',help='Own a separate loopback host limited to this serial, reusing this workspace Android keys')
 parser.add_argument('--open-settings',action='store_true',help='Launch Settings once only if the display is observed awake and unlocked')
 parser.add_argument('--verify-workflow',action='store_true',help='With --open-settings, navigate the Battery page and verify the existing read-only Go workflow against fresh protected UI')
 parser.add_argument('--binary',type=pathlib.Path,default=ROOT/'work/workflow')
 parser.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/android-physical-readiness-checks.json')
 args=parser.parse_args()
 if args.verify_workflow and not args.open_settings:parser.error("--verify-workflow requires --open-settings")
 asyncio.run(main(args))
