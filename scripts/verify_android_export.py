#!/usr/bin/env python3
"""Reopen a completed test store read-only through API and export native evidence to Bench."""
import base64,json,os,re,socket,subprocess,time,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main():
 report=json.loads((ROOT/'outputs/android-service-checks.json').read_text())
 if report.get('status')!='passed':raise RuntimeError('Completed Android service verification required')
 state=Path(report['state_directory']);run=report['runs'][0]['run_id']
 with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';log=(state/'export-service.log').open('w')
 service=subprocess.Popen([str(ROOT/'work/workflow-android'),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}'],stdout=log,stderr=log)
 def call(op,args):
  result=subprocess.run([str(ROOT/'work/workflow-android'),'call','--state',str(state),'--url',endpoint,op],input=json.dumps(args),capture_output=True,text=True,check=True,timeout=30)
  return json.loads(result.stdout)
 try:
  for _ in range(100):
   try:call('capabilities',{});break
   except subprocess.CalledProcessError:time.sleep(.1)
  else:raise RuntimeError('Export service unavailable')
  capture=call('capture.get',{'account_id':'a','run_id':run});assert capture['state']=='completed'
  events=call('evidence.search',{'account_id':'a','run_id':run,'limit':200})['events']
  event=[e for e in events if e['kind']=='ui.screenshot'][-1]
  image=call('evidence.artifact',{'account_id':'a','event_ref':run+'/'+event['id']})
  (ROOT/'outputs/android-service-battery.png').write_bytes(base64.b64decode(image['data']))
  result=subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'integrations/bench_export.py'),'--account','a','--run',run,'--url',endpoint,'--token-file',str(state/'owner.token'),'--include-images','--output',str(ROOT/'work'/('android-bench-'+uuid.uuid4().hex[:10]))],capture_output=True,text=True,check=True,timeout=90)
  export=json.loads(result.stdout);assert export['images']>0 and export['image_pixels_roundtrip_verified']
  (ROOT/'outputs/android-bench-checks.json').write_text(json.dumps(export,indent=2));print(json.dumps(export),flush=True)
 finally:
  service.terminate();service.wait(timeout=15);log.close()
if __name__=='__main__':main()
