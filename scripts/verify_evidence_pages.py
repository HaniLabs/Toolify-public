#!/usr/bin/env python3
"""Public page-boundary contracts using an explicitly synthetic private journal.
Real Cua/Bench/Go coverage is the separate verify_processes.py regression.
"""
import argparse,hashlib,json,os,pathlib,socket,subprocess,time,uuid
from client import ROOT,call,next_evidence_after

def main():
 p=argparse.ArgumentParser();p.add_argument('--binary',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/evidence-pages-public.json');args=p.parse_args();binary=args.binary.resolve()
 root=ROOT/'work'/('evidence-pages-'+uuid.uuid4().hex[:8]);root.mkdir(mode=0o700)
 env=dict(os.environ,GOMODCACHE=str(ROOT/'work/go-mod-cache'))
 subprocess.run([str(ROOT/'work/tools/go/bin/go'),'run','./scripts/seed_evidence_pages',str(root)],cwd=ROOT,env=env,check=True)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
 report={'status':'running','synthetic':True,'scope':'Public API/MCP/CLI query bounds and restart over seeded synthetic metadata; no collector or production throughput claim','checks':{},'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest()};checks=report['checks'];process=None;log=(root/'service.log').open('w')
 def launch():
  nonlocal process
  process=subprocess.Popen([str(binary),'serve','--state',str(root),'--addr',f'127.0.0.1:{port}'],cwd=ROOT,stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(root/'owner.token').read_text().strip();call('capabilities');return
   except (OSError,RuntimeError):assert process.poll() is None;time.sleep(.1)
  raise RuntimeError('Private server unavailable')
 def search(**kw):return call('evidence.search',account_id='pages',**kw)
 def rows(**kw):
  result=[];stats=[];after=0
  for _ in range(100):
   response=search(after=after,limit=200,**kw);paging=response['pagination'];stats.append(paging);result.extend(response['events'])
   assert paging['journal_read_bytes']<=paging['max_journal_read_bytes']
   assert paging['event_bytes']<=paging['max_event_bytes'] and paging['scanned_candidates']<=paging['max_scanned_candidates']
   cursor=next_evidence_after(response,after)
   if cursor is None:return result,stats
   after=cursor
  raise RuntimeError('Query did not finish')
 try:
  launch()
  sparse,stats=rows(run_id='sparse',url='needle');assert len(sparse)==1 and stats[0]['returned_events']==0 and stats[0]['stop_reason']=='scan_limit' and stats[0]['has_more']
  assert sparse[0]['data']['password']=='[REDACTED]';checks['empty_scan_limited_page_continues']=True;checks['redaction_preserved']=True;report['sparse_pages']=stats
  large,stats=rows(run_id='large');assert [e['data']['ordinal'] for e in large]==list(range(4)) and len(stats)==2 and stats[0]['stop_reason']=='byte_limit';checks['short_byte_limited_page_continues_without_loss']=True;report['large_pages']=stats
  large_sparse,stats=rows(run_id='large-sparse',url='needle');assert len(large_sparse)==1 and large_sparse[0]['data']['ordinal']==11 and stats[0]['returned_events']==0 and stats[0]['stop_reason']=='read_limit' and len(stats)==2;checks['empty_read_limited_page_continues']=True;report['large_sparse_pages']=stats
  assert call('evidence.search',account_id='foreign',run_id='large')['events']==[];checks['account_scope_preserved']=True
  request={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'evidence_search','arguments':{'account_id':'pages','run_id':'sparse','url':'needle'}}}
  response=subprocess.run([str(binary),'mcp','--url',os.environ['WORKFLOW_URL']],input=json.dumps(request)+'\n',capture_output=True,text=True,check=True,timeout=30)
  result=json.loads(response.stdout)['result'];assert not result.get('isError');value=json.loads(result['content'][0]['text']);assert value['events']==[] and value['pagination']['has_more'];checks['mcp_empty_page_continuation']=True
  response=subprocess.run([str(binary),'call','--url',os.environ['WORKFLOW_URL'],'evidence.search'],input=json.dumps({'account_id':'pages','run_id':'sparse','url':'needle','after':value['pagination']['next_after']}),capture_output=True,text=True,check=True,timeout=30)
  assert json.loads(response.stdout)['events']==sparse;checks['cli_cursor_resume']=True
  response=subprocess.run([str(binary),'call','--url',os.environ['WORKFLOW_URL'],'evidence.search'],input=json.dumps({'account_id':'pages','run_id':'large','limit':200}),capture_output=True,text=True,check=True,timeout=30)
  large_cli=json.loads(response.stdout);assert [e['id'] for e in large_cli['events']]==[e['id'] for e in large[:2]] and large_cli['pagination']['has_more'];checks['large_page_fits_cli_response_budget']=True
  process.terminate();process.wait(45);launch()
  again,stats=rows(run_id='sparse',url='needle');assert again==sparse;checks['restart_cursor_results_preserved']=True
  call('evidence.delete',account_id='pages',run_id='large');assert not rows(run_id='large')[0] and rows(run_id='sparse',url='needle')[0]==sparse;checks['deletion_preserves_other_pages']=True
  report['status']='passed'
 finally:
  if process and process.poll() is None:process.terminate();process.wait(45)
  log.close()
  if report['status']!='passed':report['status']='failed'
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  args.output.write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed';print(json.dumps(report))
if __name__=='__main__':main()
