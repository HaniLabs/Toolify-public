#!/usr/bin/env python3
"""Real Cua -> agent-authored Go verification against public Frankfurter HTTPS.
No provider credentials, fixtures, replayed responses or TLS exceptions are used.
"""
import argparse,copy,json,os,pathlib,secrets,socket,subprocess,time,uuid
from socks_fixture import SocksFixture
from urllib.parse import urlencode
from client import call,ROOT
ORIGIN='https://api.frankfurter.dev'
RULE={'id':'rates.history','url':ORIGIN+'/v2/rates','method':'GET','network':'public','read_only':True,'auth':False,'query':{'base':{'required':True,'max_bytes':3,'pattern':'[A-Z]{3}'},'quotes':{'required':True,'max_bytes':3,'pattern':'[A-Z]{3}'},'date':{'required':True,'max_bytes':10,'pattern':'[0-9]{4}-[0-9]{2}-[0-9]{2}'}},'max_calls':1,'max_response_bytes':16384}
DISCOVERY=[{'base':'EUR','quote':'USD','date':'2024-05-15'},{'base':'GBP','quote':'JPY','date':'2024-05-16'}]
FRESH=[{'base':'USD','quote':'CHF','date':'2024-05-17'},{'base':'CAD','quote':'EUR','date':'2024-05-20'},{'base':'JPY','quote':'GBP','date':'2024-05-21'}]
ROUTINE={'base':'AUD','quote':'USD','date':'2024-05-22'}
def main():
 parser=argparse.ArgumentParser();parser.add_argument("--binary",type=pathlib.Path,default=ROOT/"work/workflow-public-https");parser.add_argument("--socks-proxy",action="store_true");parser.add_argument("--output",type=pathlib.Path,default=ROOT/"outputs/public-https-verification.json");args=parser.parse_args()
 proxy=SocksFixture(public_https=True) if args.socks_proxy else None
 state=ROOT/'work'/('public-https-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 runner=secrets.token_hex(32);(state/'principals.json').write_text(json.dumps({runner:'rates-reader'}));(state/'principals.json').chmod(0o600)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
 log=(state/'service.log').open('w');process=None;active=None;owner=None
 report={'status':'incomplete','controlled_fixture':False,'provider':ORIGIN,'state_directory':str(state),'scope':'public unauthenticated historical JSON GET; exact fixed operation; macOS Cua and broker execution'}
 def start_service():
  p=subprocess.Popen([str(args.binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return p
   except Exception:
    if p.poll() is not None:raise RuntimeError('Private service exited')
    time.sleep(.1)
  raise RuntimeError('Service readiness timeout')
 def capture():return call('capture.start',account_id='rates')['run_id']
 def observe(data):
  url=RULE['url']+'?'+urlencode({'base':data['base'],'quotes':data['quote'],'date':data['date']})
  call('capture.action',account_id='rates',run_id=active,tool='browser_navigate',arguments={'url':url})
  snap=call('capture.action',account_id='rates',run_id=active,tool='get_browser_state',arguments={'snapshot_format':'semantic_v2','include_screenshot':True})
  matches=[]
  for node in snap['result']['content_refs']:
   if node.get('frame')=='main' and node.get('visibility')=='in_viewport' and isinstance(node.get('name'),str) and node['name'].startswith('['):matches.append(json.loads(node['name']))
  assert len(matches)==1 and len(matches[0])==1,snap['result']
  value=matches[0][0];assert value['base']==data['base'] and value['quote']==data['quote'] and value['date']==data['date'] and value['rate']>0,value
  return {'input':data,'expected':matches[0],'outcome_evidence':snap['evidence_ref']}
 def finish_capture():
  call('capture.stop',account_id='rates',run_id=active)
  record=call('capture.get',account_id='rates',run_id=active);assert record['state']=='completed' and not record.get('cleanup_error'),record
  return record
 def wait(job):
  deadline=time.monotonic()+35
  while time.monotonic()<deadline:
   job=call('job.get',account_id='rates',job_id=job['id'])
   if job['state'] not in ['queued','running']:return job
   time.sleep(.1)
  raise AssertionError('Job did not settle')
 def tls_audit(result):
  events=result['broker']['events'];assert len(events)==1 and result['broker']['calls']=={'rates.history':1},result
  e=events[0];c=e['connection'];assert e['network']=='public' and e['status']==200 and e['url']==RULE['url'] and c['tls_verified'] and c['server_name']=='api.frankfurter.dev' and c['tls_version'] in ['TLS 1.2','TLS 1.3'] and c['remote_address'] and not c['reused'],e
  if proxy:assert c["route"]=="socks5" and c["proxy_address"]==proxy.address and c["remote_address"]==proxy.address and c["requested_destination"],c
  else:assert c["route"]=="direct",c
  return c
 try:
  process=start_service();owner=os.environ['WORKFLOW_TOKEN']
  call('environment.put',id='public-rates',kind='browser',origins=[ORIGIN],http_rules=[RULE],**({'http_proxy':proxy.route()} if proxy else {}))
  call('account.put',id='rates',environment_id='public-rates',principals=['rates-reader'],grants={'rates-reader':['workflow.run','workflow.validate','workflow.get','job.get']},http_operations={'rates-reader':['rates.history']})
  print('Discovering real public historical rates through Cua',flush=True)
  active=capture();discovery=active;observed=[observe(v) for v in DISCOVERY]
  responses=call('evidence.search',account_id='rates',run_id=active,kind='Network.responseReceived',limit=100)['events']
  responses=[e for e in responses if e['data'].get('url','').startswith(RULE['url']+'?')];assert len(responses)>=2
  refs=[active+'/'+e['id'] for e in responses];report.update(discovery_observations=observed,discovery_network=responses,discovery_capture=finish_capture());active=None
  version=call('workflow.create',account_id='rates',name='public-historical-rates',description='Historical reference rate for one distinct currency pair and an exact provider date',mode='http',transport='broker',operations=['rates.history'],read_only=True,requires_auth=False,timeout_seconds=25,allowed_origins=[ORIGIN],evidence=refs,source=(ROOT/'examples/publicrates/workflow.go').read_text())
  version=call('workflow.build',account_id='rates',version_id=version['id'])
  print('Observing three changed inputs in a fresh Cua capture',flush=True)
  active=capture();assert active!=discovery;cases=[observe(v) for v in FRESH]
  try:call('workflow.validate',account_id='rates',version_id=version['id'],cases=cases)
  except RuntimeError:report['active_capture_validation_refused']=True
  else:raise AssertionError('Live capture accepted as completed outcome')
  report['validation_capture']=finish_capture();active=None
  os.environ['WORKFLOW_TOKEN']=runner
  try:call('workflow.validate',account_id='rates',version_id=version['id'],cases=cases)
  except RuntimeError as e:assert 'evidence.artifact' in str(e);report['missing_artifact_grant_refused']=True
  else:raise AssertionError('Protected outcome used without explicit grant')
  os.environ['WORKFLOW_TOKEN']=owner
  tampered=copy.deepcopy(cases);tampered[0]['expected'][0]['rate']+=1
  try:call('workflow.validate',account_id='rates',version_id=version['id'],cases=tampered)
  except RuntimeError:report['altered_expected_refused']=True
  else:raise AssertionError('Invented outcome promoted')
  version=call('workflow.validate',account_id='rates',version_id=version['id'],cases=cases);assert version['validated'],version
  report.update(version=version,validation_cases=cases)
  # Validate every successful upstream connection from the returned validation records.
  for case in version['validation']:
   events=case['broker']['events'];assert len(events)==1 and events[0]['connection']['tls_verified'] and events[0]['connection']['server_name']=='api.frankfurter.dev',case
  if proxy:
   for case in version['validation']:
    c=case['broker']['events'][0]['connection'];assert c['route']=='socks5' and c['proxy_address']==proxy.address and c['remote_address']==proxy.address and c['requested_destination']
  print('Validated public HTTPS; restarting service and executing via delegated MCP',flush=True)
  process.terminate();process.wait(timeout=30);process=start_service();report['service_restart']=True
  os.environ['WORKFLOW_TOKEN']=runner
  command=[str(args.binary),'mcp','--url',os.environ['WORKFLOW_URL']]
  mcp=subprocess.run(command,input=json.dumps({'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'workflow_run','arguments':{'account_id':'rates','version_id':version['id'],'input':ROUTINE}}})+'\n',capture_output=True,text=True,check=True,timeout=10)
  reply=json.loads(mcp.stdout)['result'];assert not reply['isError'],reply
  job=wait(json.loads(reply['content'][0]['text']));assert job['state']=='completed',job;report['routine_connection']=tls_audit(job['result']);report['execution']=job
  # CLI reads the same durable job, with the same delegated principal.
  cli=subprocess.run([str(args.binary),'call','--url',os.environ['WORKFLOW_URL'],'job.get'],input=json.dumps({'account_id':'rates','job_id':job['id']}),capture_output=True,text=True,check=True,timeout=10)
  assert json.loads(cli.stdout)['id']==job['id'];report['delegated_mcp_and_cli']=True
  os.environ['WORKFLOW_TOKEN']=owner
  active=capture();routine=observe(ROUTINE);assert routine['expected']==job['result']['output'];report['routine_outcome']=routine;report['routine_capture']=finish_capture();active=None
  bad=wait(call('workflow.run',account_id='rates',version_id=version['id'],input={'base':'USD','quote':'USD','date':'2024-05-22'}));assert bad['state']=='failed' and not bad['result']['broker']['calls'],bad;report['invalid_input_no_upstream_request']=True
  if proxy:
   report['proxy']={'configuration':proxy.route(),'connections':proxy.snapshot(),'browser_routing':'unchanged Cua-managed routing; http_proxy configures only Go HTTP'}
   proxy.close()
   unavailable=wait(call('workflow.run',account_id='rates',version_id=version['id'],input=ROUTINE));assert unavailable['state']=='failed' and unavailable['result']['broker']['events'][0].get('status',0)!=200,unavailable
   report['proxy_outage_no_direct_fallback']=True
  report['status']='passed'
 finally:
  if owner:os.environ['WORKFLOW_TOKEN']=owner
  if active:
   try:call('capture.stop',account_id='rates',run_id=active)
   except Exception:pass
  if process and process.poll() is None:process.terminate();process.wait(timeout=45)
  log.close()
  if proxy:proxy.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  args.output.write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'report':str(args.output)}),flush=True)
if __name__=='__main__':main()
