#!/usr/bin/env python3
"""Real bounded Perfetto capture with Cua UI, protected artifacts and Bench export."""
from client import next_evidence_after
import base64,hashlib,json,os,socket,subprocess,time,uuid,xml.etree.ElementTree as ET
from client import call,ROOT

def main():
 state=ROOT/'work'/('android-perfetto-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 log=(state/'service.log').open('w')
 process=subprocess.Popen([str(ROOT/'work/workflow-perfetto'),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver'),'--android-python',str(ROOT/'work/android/venv/bin/python'),'--android-bridge',str(ROOT/'integrations/android/bridge.py')],stdout=log,stderr=log)
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};active=None
 report={'state_directory':str(state),'scope':'controlled Settings app on Cua-owned local Android 14 emulator','status':'incomplete'}
 try:
  os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');break
   except Exception:time.sleep(.1)
  else:raise RuntimeError('Service unavailable')
  for name,seconds,stream in [('device',90,True),('bounded',10,False)]:
   call('environment.put',id=name,kind='android-emulator',android_package='com.android.settings',android_logcat_stream=stream,android_perfetto_seconds=seconds)
   call('account.put',id=name,environment_id=name)
  account='device'
  print('Starting Cua Android capture with Perfetto and logcat',flush=True)
  start=call('capture.start',account_id=account);active=start['run_id'];report['run_id']=active
  def action(tool,**args):return call('capture.action',account_id=account,run_id=active,tool=tool,arguments=args)
  def rows(kind):
   result=[];after=0
   for _ in range(100):
    response=call('evidence.search',account_id=account,run_id=active,kind=kind,after=after,limit=200)
    page=response['events'];result.extend(page)
    next_after=next_evidence_after(response,after)
    if next_after is None:return result
    after=next_after
   raise AssertionError('Evidence page budget')
  def snapshot():
   for _ in range(5):
    try:
     snap=action('android_snapshot');raw=call('evidence.artifact',account_id=account,event_ref=snap['artifacts'][0]);xml=ET.fromstring(raw['text'])
     if snap['result']['interaction_available']:return snap,xml
    except RuntimeError as e:
     if 'Fresh native UI unavailable' not in str(e):raise
    time.sleep(2)
   raise AssertionError('Fresh Settings UI unavailable')
  action('android_launch');snap,xml=snapshot()
  nodes=[n for n in xml.iter('node') if n.get('text')=='Battery' and n.get('workflow-ref')];assert len(nodes)==1
  action('android_tap',snapshot_id=snap['result']['snapshot_id'],ref=nodes[0].get('workflow-ref'))
  snap,xml=snapshot();assert any(n.get('text')=='Battery usage' for n in xml.iter('node'))
  report['ui_outcome']=snap['evidence_ref']
  print('Cua Battery outcome observed; stopping and draining both collectors',flush=True)
  call('capture.stop',account_id=account,run_id=active)
  record=call('capture.get',account_id=account,run_id=active)
  assert record['state']=='completed' and not record.get('cleanup_error'),record
  assert record['coverage']['modules']['android-perfetto']=='recorded bounded window'
  assert record['coverage']['modules']['android-logcat']=='streamed'
  reports=rows('android.perfetto.report');chunks=rows('android.perfetto.chunk');assert len(reports)==1 and chunks
  ref=active+'/'+reports[0]['id'];artifact=call('evidence.artifact',account_id=account,event_ref=ref);decoded=json.loads(artifact['text'])
  assert decoded['ended_by']=='stop_requested',decoded['ended_by']
  assert decoded['processes'] and decoded['slices'] and decoded['total_app_slices']>0
  assert decoded['boot_id']==start['binding']['boot_id'] and all(p['cmdline']=='com.android.settings' for p in decoded['processes'])
  epochs={p['upid']:p['pid'] for p in decoded['processes']};assert all(epochs[s['upid']]==s['pid'] for s in decoded['slices'])
  assert all(not e.get('links') for e in reports+chunks)
  metadata=json.dumps(reports+chunks);assert all(s.get('name','') not in metadata for s in decoded['slices'] if s.get('name'))
  raw=b''.join(base64.b64decode(call('evidence.artifact',account_id=account,event_ref=active+'/'+e['id'])['data']) for e in sorted(chunks,key=lambda e:e['data']['index']))
  assert len(raw)==decoded['trace_bytes'] and hashlib.sha256(raw).hexdigest()==decoded['trace_sha256']
  trace=state/'verified.pftrace';trace.write_bytes(raw);trace.chmod(0o600)
  # Independent reparse of the API-reassembled binary through the pinned CLI.
  import sys
  sys.path.insert(0,str(ROOT))
  from integrations.android.perfetto_capture import analyze
  reparsed=analyze(trace,'com.android.settings');assert reparsed['total_app_slices']==decoded['total_app_slices'] and reparsed['diagnostics']==decoded['diagnostics']
  try:call('evidence.artifact',account_id='bounded',event_ref=ref)
  except RuntimeError:pass
  else:raise AssertionError('Cross-account trace disclosed')
  report.update(capture=record,artifact_ref=ref,processes=decoded['processes'],slice_count=decoded['total_app_slices'],retained_slices=len(decoded['slices']),diagnostics=decoded['diagnostics'],trace_sha256=decoded['trace_sha256'],trace_bytes=len(raw),chunks=len(chunks),protected_binary_roundtrip=True,independent_reparse=True,cross_account_refusal=True,log_records=len(rows('android.stream.log')))
  export=subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'integrations/bench_export.py'),'--account',account,'--run',active,'--url',os.environ['WORKFLOW_URL'],'--token-file',str(state/'owner.token'),'--include-images','--output',str(state/'bench-export')],capture_output=True,text=True,check=True,timeout=90)
  report['bench']=json.loads(export.stdout);assert report['bench']['image_pixels_roundtrip_verified']
  active=None;account='bounded'
  print('Testing automatic 10-second completion while Cua capture remains active',flush=True)
  start=call('capture.start',account_id=account);active=start['run_id']
  deadline=time.monotonic()+45
  while time.monotonic()<deadline:
   reports=rows('android.perfetto.report')
   if reports:break
   time.sleep(.5)
  assert len(reports)==1
  decoded=json.loads(call('evidence.artifact',account_id=account,event_ref=active+'/'+reports[0]['id'])['text'])
  assert decoded['ended_by']=='duration_limit'
  assert call('capture.get',account_id=account,run_id=active)['state']=='running'
  action('android_launch');snapshot()  # Cua remains usable after finite trace window.
  call('capture.stop',account_id=account,run_id=active)
  record=call('capture.get',account_id=account,run_id=active);assert record['state']=='completed' and not record.get('cleanup_error'),record
  report['duration_capture']=record;report['post_window_cua_usable']=True;active=None
  report['status']='passed'
 finally:
  if active:
   try:call('capture.stop',account_id=account,run_id=active)
   except Exception:pass
  process.terminate()
  try:process.wait(timeout=60)
  except subprocess.TimeoutExpired:process.kill();process.wait();report['forced_shutdown']=True
  log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/android-perfetto-verification.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'report':'outputs/android-perfetto-verification.json'}),flush=True)
if __name__=='__main__':main()
