#!/usr/bin/env python3
"""Real Cua evidence and Go interactive runtime, using private test authority."""
import json,os,socket,subprocess,time,uuid
from client import call,ROOT
from verify_fixture import Browser

def main():
 state=ROOT/'work'/('interactive-runtime-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};log=(state/'service.log').open('w')
 process=subprocess.Popen([str(ROOT/'work/workflow'),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
 browser=None;report={'state_directory':str(state),'internal_runtime_only':True}
 try:
  os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');break
   except Exception:time.sleep(.1)
  else:raise RuntimeError('Private service unavailable')
  call('environment.put',id='env',kind='browser',origins=['http://127.0.0.1:7320']);call('account.put',id='interactive',environment_id='env')
  browser=Browser('interactive');browser.navigate();discovery=browser.search('blue');browser.stop();browser=None
  browser=Browser('interactive');browser.navigate();cases=[browser.search(q) for q in ['green','absent']]
  ready={'state_directory':str(state),'url':os.environ['WORKFLOW_URL'],'run_id':browser.run,'discovery_evidence':[discovery['outcome_evidence']],'cases':cases}
  (ROOT/'work/interactive-ready.json').write_text(json.dumps(ready))
  run=subprocess.run([str(ROOT/'work/verify-interactive-runner')],capture_output=True,text=True,timeout=180)
  if run.returncode:raise RuntimeError(run.stderr)
  print(run.stdout,flush=True)
  report.update(discovery=discovery,independent_cases=cases,execution_report='outputs/interactive-runtime-execution.json',validation_run=browser.run)
  browser.stop();record=call('capture.get',account_id='interactive',run_id=browser.run);assert record['state']=='completed' and not record.get('cleanup_error'),record
  report['capture']=record;browser=None;report['status']='passed'
 finally:
  if browser:
   try:browser.stop()
   except Exception:pass
  process.terminate();process.wait(timeout=20);log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/interactive-runtime-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status']}))
if __name__=='__main__':main()
