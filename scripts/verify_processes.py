#!/usr/bin/env python3
"""Real Cua owned-browser process evidence plus existing agent-authored Go regression.
Requires the documented catalog fixture on 7320. Uses and closes a private service.
"""
from client import next_evidence_after
import argparse,collections,hashlib,json,os,pathlib,socket,subprocess,time,uuid
from client import call,ROOT
from verify_fixture import Browser,wait_job

def rows(account,run,**filters):
 result=[];after=0
 while True:
  response=call('evidence.search',account_id=account,run_id=run,after=after,limit=200,**filters)
  page=response['events'];result+=page
  next_after=next_evidence_after(response,after)
  if next_after is None:return result
  after=next_after

def main():
 p=argparse.ArgumentParser();p.add_argument('--binary',type=pathlib.Path,default=ROOT/'work/workflow-processes');p.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/process-capture-checks.json');args=p.parse_args()
 suffix=uuid.uuid4().hex[:10];state=ROOT/'work'/('process-capture-'+suffix);state.mkdir(mode=0o700)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 endpoint=f'http://127.0.0.1:{port}';previous={k:os.environ.get(k) for k in ('WORKFLOW_URL','WORKFLOW_TOKEN')};os.environ['WORKFLOW_URL']=endpoint
 log=(state/'service.log').open('w');process=None
 def start():
  nonlocal process
  process=subprocess.Popen([str(args.binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
  for _ in range(100):
   if process.poll() is not None:raise RuntimeError('Private service exited')
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except Exception:time.sleep(.1)
  raise RuntimeError('Private service not ready')
 def stop():
  process.terminate();process.wait(timeout=45);assert 'DATA RACE' not in (state/'service.log').read_text()
 try:
  start();assert call('capabilities')['host_processes']['available']
  subprocess.run([str(ROOT/'work/venv/bin/python'),'scripts/verify_fixture.py','--auth','--broker','--host-processes','--output',str(args.output)],cwd=ROOT,check=True)
  report=json.loads(args.output.read_text());account=report['account_id'];run=report['discovery_run'];events=rows(account,run)
  captured=call('capture.get',account_id=account,run_id=run);root=captured['process_id']
  context=call('evidence.search',account_id=account,run_id=run,kind='never-observed')
  assert context['events']==[] and context['run_coverage'][0]['coverage']==captured['coverage']
  assert not context['pagination']['has_more'] and context['pagination']['stop_reason']=='exhausted'
  assert context['run_coverage'][0]['status']=='reported' and context['coverage_context']['omitted_runs']==0
  pe=[e for e in events if e['kind'].startswith('host.process.')];pids={e['process_id'] for e in pe};assert root in pids and len(pids)>1,(root,pids)
  assert all(e['data']['root_pid']==root for e in pe)
  epochs={e['data']['root_identity'] for e in pe};assert len(epochs)==1
  by_sample=collections.defaultdict(dict)
  for event in pe:
   data=event['data'];assert set(data)=={'process_identity','parent_pid','parent_identity','root_pid','root_identity','kernel_state','sample_started','sample_ended','relationship'}
   assert all(link['status']=='inferred' for link in event.get('links',[]))
   if event['kind']=='host.process.sample':by_sample[data['sample_started']][event['process_id']]=data
  for sample in by_sample.values():
   for pid,data in sample.items():
    if pid!=root:assert sample[data['parent_pid']]['process_identity']==data['parent_identity']
  linked=[e for e in pe if e.get('links')];assert linked,'No actual action timing links observed'
  assert report['coverage']['coverage']['modules']['macos-process-tree']=='enabled',report['coverage']
  chosen=next(pid for pid in pids if pid!=root);filtered=rows(account,run,process_id=chosen);assert filtered and all(e['process_id']==chosen for e in filtered)
  call('environment.put',id='off-env',kind='browser',origins=['http://127.0.0.1:7320'])
  call('account.put',id='off',environment_id='off-env',principals=['other-agent'])
  browser=Browser('off')
  try:
   pending=call('evidence.search',account_id='off',run_id=browser.run,kind='never-observed')
   assert pending['events']==[] and pending['run_coverage'][0]['status']=='pending'
   browser.navigate();browser.search('blue')
  finally:off=browser.stop()
  assert not any(e['kind'].startswith('host.process.') for e in rows('off',browser.run))
  assert off['coverage']['modules']['macos-process-tree']=='disabled'
  assert rows('off',run)==[]
  assert call('evidence.search',account_id='off',run_id=run)['run_coverage']==[]
  token=state/'other.token'
  subprocess.run([str(args.binary),'token-create','--state',str(state),'--url',endpoint,'--principal','other-agent','--out',str(token)],check=True,capture_output=True,text=True)
  owner=os.environ['WORKFLOW_TOKEN'];os.environ['WORKFLOW_TOKEN']=token.read_text().strip()
  try:
   denied=False
   try:rows(account,run)
   except RuntimeError:denied=True
   assert denied,'Foreign principal read process metadata'
  finally:os.environ['WORKFLOW_TOKEN']=owner
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'evidence_search','arguments':{'account_id':account,'run_id':run,'process_id':chosen}}}
  response=subprocess.run([str(args.binary),'mcp','--state',str(state),'--url',endpoint],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True)
  result=json.loads(response.stdout)['result'];assert not result.get('isError',False)
  mcp_query=json.loads(result['content'][0]['text']);assert mcp_query['run_coverage'][0]['coverage']==captured['coverage']
  mcp_events=mcp_query['events'];assert mcp_events and all(e['process_id']==chosen for e in mcp_events)
  trace=ROOT/'outputs'/('process-capture-trace-'+suffix)
  export=subprocess.run([str(ROOT/'work/venv/bin/python'),str(ROOT/'integrations/bench_export.py'),'--run',run,'--account',account,'--output',str(trace),'--url',endpoint,'--token-file',str(state/'owner.token')],capture_output=True,text=True,check=True)
  from datasets import load_from_disk
  restored=[json.loads(row['data_json']) for row in load_from_disk(trace)]
  assert [e for e in restored if e['kind'].startswith('host.process.')]==pe
  stop();start()
  assert rows(account,run,process_id=chosen)==filtered
  assert call('evidence.search',account_id=account,run_id=run,kind='never-observed')['run_coverage'][0]['coverage']==captured['coverage']
  call('evidence.delete',account_id='off',run_id=browser.run)
  assert rows('off',browser.run)==[] and rows(account,run,process_id=chosen)==filtered
  restarted=Browser(account)
  try:
   restarted.navigate('/private');restarted.search('blue')
  finally:restarted_coverage=restarted.stop()
  assert restarted_coverage['coverage']['modules']['macos-process-tree']=='enabled'
  assert rows(account,restarted.run,kind='host.process.sample')
  job=wait_job(account,call('workflow.run',account_id=account,version_id=report['version']['id'],input={'query':'blue'}));assert job['state']=='completed',job
  stop()
  report.update(status='passed',binary_sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),evidence_query_contract={'completed_coverage_matches_durable_record':True,'empty_filtered_page_retains_context':True,'active_capture_pending_context':True,'foreign_run_context_hidden':True,'mcp_coverage_included':True,'restart_context_persisted':True,'deletion_rebuild_preserves_other_accounts':True,'explicit_pagination_and_bench_cursor_consumers':True},process_evidence={'root_pid':root,'observed_processes':len(pids),'event_counts':dict(collections.Counter(e['kind'] for e in pe)),'action_linked_events':len(linked),'parent_epoch_chains_checked':True,'process_filter_and_mcp':True,'account_and_principal_isolation':True,'default_opt_out':True,'bench_exact_process_roundtrip':True,'restart_evidence_and_opt_in_persistence':True,'restarted_coverage':restarted_coverage,'scope':'macOS current-user owned browser tree; sampled parentage and inferred timing only; no request-to-renderer attribution or native UI verification'},bench=json.loads(export.stdout),restart_execution=job,race_detector_reported_errors=False)
  args.output.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'report':str(args.output),'processes':len(pids),'process_events':len(pe),'action_linked':len(linked),'status':'passed'},indent=2))
 finally:
  if process is not None and process.poll() is None:process.terminate();process.wait(timeout=45)
  log.close()
  for key,value in previous.items():
   if value is None:os.environ.pop(key,None)
   else:os.environ[key]=value

if __name__=='__main__':main()
