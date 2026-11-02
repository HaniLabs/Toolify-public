#!/usr/bin/env python3
"""Real Cua cookie handoff/recovery through the selected Go HTTP route.
Requires the documented controlled catalog fixture listening on port 7320.
"""
import argparse,json,os,pathlib,socket,subprocess,time,uuid
from client import call,ROOT
from socks_fixture import SocksFixture
from verify_fixture import wait_job

def main():
 p=argparse.ArgumentParser();p.add_argument('--binary',type=pathlib.Path,default=ROOT/'work/workflow-proxy');p.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/proxy-cookie-checks.json');args=p.parse_args()
 state=ROOT/'work'/('proxy-cookie-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 previous={k:os.environ.get(k) for k in ('WORKFLOW_URL','WORKFLOW_TOKEN')};os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
 proxy=SocksFixture(targets=[('127.0.0.1',7320)]);log=(state/'service.log').open('w');process=None
 try:
  process=subprocess.Popen([str(args.binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
  for _ in range(100):
   if process.poll() is not None:raise RuntimeError('Private service exited')
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');break
   except Exception:time.sleep(.1)
  else:raise RuntimeError('Private service not ready')
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--auth','--broker','--http-proxy',proxy.address,'--output',str(args.output)],cwd=ROOT,check=True)
  report=json.loads(args.output.read_text())
  for result in [*report['version']['validation'],report['execution']['result'],report['recovery']['resumed_job']['result']]:
   conn=result['broker']['events'][0]['connection'];assert conn['route']=='socks5' and conn['proxy_address']==proxy.address and conn['remote_address']==proxy.address
  proxy.close()
  failed=wait_job(report['account_id'],call('workflow.run',account_id=report['account_id'],version_id=report['version']['id'],input={'query':'green'}))
  assert failed['state']=='needs-sign-in',failed
  call('job.cancel',account_id=report['account_id'],job_id=failed['id'])
  report.update(status='passed',proxy={'configuration':proxy.route(),'connections':proxy.snapshot(),'identity_outage_no_direct_fallback':True,'browser_routing':'unchanged Cua-managed routing; http_proxy configures only Go HTTP'})
  process.terminate();process.wait(timeout=45);assert 'DATA RACE' not in (state/'service.log').read_text()
  args.output.write_text(json.dumps(report,indent=2)+'\n');print('Cookie identity, saved reads, recovery and proxy outage passed',flush=True)
 finally:
  if process is not None and process.poll() is None:process.terminate();process.wait(timeout=45)
  proxy.close();log.close()
  for key,value in previous.items():
   if value is None:os.environ.pop(key,None)
   else:os.environ[key]=value
if __name__=='__main__':main()
