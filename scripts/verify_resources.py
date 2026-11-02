#!/usr/bin/env python3
"""Controlled real Cua validation plus saved-Go resource exhaustion and restart.
The CPU and memory branches are deliberate test source, never production operations.
"""
import argparse,importlib.util,json,os,pathlib,socket,subprocess,threading,time,uuid
from http.server import ThreadingHTTPServer
from client import call,ROOT
from verify_fixture import Browser,wait_job


def main():
 parser=argparse.ArgumentParser();parser.add_argument('--binary',type=pathlib.Path,default=ROOT/'work/workflow-resources');parser.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/resource-execution-checks.json');args=parser.parse_args()
 spec=importlib.util.spec_from_file_location('resource_fixture',ROOT/'examples/catalog/server.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 class Handler(module.Handler):
  def log_message(self,*args):pass
 fixture=ThreadingHTTPServer(('127.0.0.1',0),Handler);threading.Thread(target=fixture.serve_forever,daemon=True).start();origin=f'http://127.0.0.1:{fixture.server_port}'
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 state=ROOT/'work'/('resources-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 endpoint=f'http://127.0.0.1:{port}';log=(state/'service.log').open('w');process=None;browser=None
 previous={key:os.environ.get(key) for key in ('WORKFLOW_URL','WORKFLOW_TOKEN')}
 def start():
  nonlocal process
  process=subprocess.Popen([str(args.binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
  for _ in range(100):
   if process.poll() is not None:raise RuntimeError('Private service exited')
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();return call('capabilities')
   except Exception:time.sleep(.1)
  raise RuntimeError('Service unavailable')
 def checked(execution):
  assert execution['limits_applied'] and execution['cpu_seconds']==1 and execution['wall_seconds']==10 and execution['open_files']==128 and execution['core_bytes']==0 and execution['cpu_poll_ms']==25 and execution['memory_mib']==64 and execution['memory_poll_ms']==25 and execution['peak_resident_bytes']>0,execution
  assert not execution.get('monitor_error'),execution
 try:
  os.environ['WORKFLOW_URL']=endpoint;capabilities=start();assert capabilities['execution_resources']['available'] and capabilities['execution_resources']['resident_memory_budget']
  call('environment.put',id='env',kind='browser',origins=[origin],http_rules=[{'id':'catalog.lookup','url':origin+'/api/catalog','method':'GET','network':'loopback','read_only':True,'auth':False,'query':{'q':{'required':True,'max_bytes':200}},'max_calls':1,'max_response_bytes':65536}])
  call('account.put',id='a',environment_id='env',principals=[])
  browser=Browser('a');discovery=browser.run;browser.action('browser_navigate',url=origin+'/');observed=browser.search('blue');browser.stop();browser=None
  source=(ROOT/'examples/brokercatalog/workflow.go').read_text().replace('payload, _ :=', '''if input.Query == "__cpu_test__" { for {} }
 if input.Query == "__memory_test__" {
  var held [][]byte
  for n:=0;n<32;n++ {block:=make([]byte,4<<20);for i:=0;i<len(block);i+=4096 {block[i]=1};held=append(held,block);time.Sleep(5*time.Millisecond)}
  time.Sleep(time.Second);sum:=0;for _,block:=range held {sum+=int(block[0])};return json.NewEncoder(os.Stdout).Encode(map[string]int{"blocks":sum})
 }
 payload, _ :=''')
  version=call('workflow.create',account_id='a',name='resource-catalog',description='Controlled CPU/memory exhaustion tests and Cua catalog outcomes',mode='http',transport='broker',operations=['catalog.lookup'],read_only=True,requires_auth=False,timeout_seconds=10,cpu_seconds=1,memory_mib=64,allowed_origins=[origin],evidence=[observed['outcome_evidence']],source=source)
  version=call('workflow.build',account_id='a',version_id=version['id'])
  browser=Browser('a');fresh_run=browser.run;browser.action('browser_navigate',url=origin+'/');cases=[browser.search(q) for q in ['green','red','absent']];browser.stop();browser=None
  version=call('workflow.validate',account_id='a',version_id=version['id'],cases=cases);assert version['validated'] and version['spec']['cpu_seconds']==1 and version['spec']['memory_mib']==64
  for case in version['validation']:checked(case['execution']);assert not case['execution']['cpu_exceeded']
  release=call('workflow.promote',account_id='a',version_id=version['id'],expected_revision=0)
  exhausted=wait_job('a',call('workflow.run',account_id='a',workflow_name='resource-catalog',input={'query':'__cpu_test__'}))
  assert exhausted['state']=='failed' and 'CPU budget exceeded' in exhausted['error'],exhausted
  checked(exhausted['result']['execution']);assert exhausted['result']['execution']['cpu_exceeded'] and not exhausted['result']['execution'].get('context_error') and exhausted['result']['duration_ms']<8000
  assert exhausted['result']['output'] is None
  memory_exhausted=wait_job('a',call('workflow.run',account_id='a',workflow_name='resource-catalog',input={'query':'__memory_test__'}))
  assert memory_exhausted['state']=='failed' and 'resident memory budget exceeded' in memory_exhausted['error'],memory_exhausted
  mx=memory_exhausted['result']['execution'];checked(mx);assert mx['memory_exceeded'] and mx['sampled_resident_bytes']>=64*1024*1024 and not mx['cpu_exceeded'] and not mx.get('context_error')
  assert memory_exhausted['result']['output'] is None and memory_exhausted['result']['duration_ms']<8000
  ordinary=wait_job('a',call('workflow.run',account_id='a',workflow_name='resource-catalog',input={'query':'green'}));assert ordinary['state']=='completed' and ordinary['result']['output']==cases[0]['expected'];checked(ordinary['result']['execution'])
  print('Fresh Cua validation, CPU and memory exhaustion passed; ordinary run remained healthy',flush=True)
  process.terminate();process.wait(timeout=45);start()
  assert call('workflow.resolve',account_id='a',workflow_name='resource-catalog')==release
  assert call('job.get',account_id='a',job_id=memory_exhausted['id'])['result']['execution']==mx
  persisted=call('job.get',account_id='a',job_id=exhausted['id']);assert persisted['result']['execution']==exhausted['result']['execution']
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'workflow_run','arguments':{'account_id':'a','workflow_name':'resource-catalog','input':{'query':'red'}}}}
  response=json.loads(subprocess.run([str(args.binary),'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True).stdout)['result'];assert not response.get('isError'),response
  mcp_job=wait_job('a',json.loads(response['content'][0]['text']));assert mcp_job['state']=='completed' and mcp_job['result']['output']==cases[1]['expected'];checked(mcp_job['result']['execution'])
  cli=json.loads(subprocess.run([str(args.binary),'call','--state',str(state),'--url',endpoint,'job.get'],input=json.dumps({'account_id':'a','job_id':mcp_job['id']}),capture_output=True,text=True,check=True).stdout);assert cli['result']['execution']==mcp_job['result']['execution']
  process.terminate();process.wait(timeout=45);assert 'DATA RACE' not in (state/'service.log').read_text()
  report={'status':'passed','scope':'controlled macOS Cua/Go CPU and sampled resident-memory budgets; no hard memory isolation or aggregate quota claim','private_state':str(state),'discovery_run':discovery,'validation_run':fresh_run,'version':version,'release':release,'cpu_exhausted_job':exhausted,'memory_exhausted_job':memory_exhausted,'normal_job':ordinary,'restart_failure_preserved':True,'mcp_job_after_restart':mcp_job,'cli_report_matches':True,'capabilities':capabilities['execution_resources'],'race_detector_reported_errors':False}
  args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(json.dumps(report,indent=2));print(json.dumps({'report':str(args.output),'cpu_exhausted_execution':exhausted['result']['execution'],'memory_exhausted_execution':mx,'fresh_cases':len(cases),'status':'passed'},indent=2))
 finally:
  if browser is not None:
   try:browser.stop()
   except Exception:pass
  if process is not None and process.poll() is None:
   process.terminate()
   try:process.wait(timeout=45)
   except subprocess.TimeoutExpired:process.kill();process.wait()
  fixture.shutdown();fixture.server_close();log.close()
  for key,value in previous.items():
   if value is None:os.environ.pop(key,None)
   else:os.environ[key]=value
if __name__=='__main__':main()
