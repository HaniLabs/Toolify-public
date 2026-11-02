#!/usr/bin/env python3
"""Typed contracts with actual Cua outcomes and an existing agent-authored Go source.
Uses private coordinator state and the documented local catalog fixture on 7320.
"""
import argparse,copy,datetime,hashlib,json,os,pathlib,socket,subprocess,time,urllib.request,urllib.error,uuid
from client import ROOT,call
from verify_fixture import Browser,wait_job

def main():
 p=argparse.ArgumentParser();p.add_argument('--binary',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/workflow-contracts-cua.json');args=p.parse_args();binary=args.binary.resolve()
 state=ROOT/'work'/('workflow-contracts-'+uuid.uuid4().hex[:8]);state.mkdir(mode=0o700)
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 url=f'http://127.0.0.1:{port}';saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']};os.environ['WORKFLOW_URL']=url
 log=(state/'service.log').open('w');process=None;checks={};report={'status':'running','controlled_fixture':True,'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'checks':checks}
 def launch():
  nonlocal process
  process=subprocess.Popen([str(binary),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],cwd=ROOT,stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return
   except (OSError,RuntimeError):assert process.poll() is None;time.sleep(.1)
  raise RuntimeError('Private coordinator unavailable')
 def denied(op,match,**kw):
  try:call(op,**kw)
  except RuntimeError as e:assert match in str(e),str(e);return
  raise AssertionError(op+' unexpectedly admitted')
 try:
  launch();origin='http://127.0.0.1:7320'
  rule={'id':'catalog.lookup','url':origin+'/api/catalog','method':'GET','network':'loopback','read_only':True,'auth':False,'query':{'q':{'required':True,'max_bytes':200}},'max_calls':1,'max_response_bytes':65536}
  call('environment.put',id='env',kind='browser',origins=[origin],http_rules=[rule]);call('account.put',id='typed',environment_id='env')
  browser=Browser('typed')
  try:browser.navigate();browser.search('blue');rows=call('evidence.search',account_id='typed',run_id=browser.run,kind='Network.requestWillBeSent')['events'];refs=[r['run_id']+'/'+r['id'] for r in rows if '/api/catalog?' in r['data']['url']]
  finally:browser.stop()
  obj=lambda properties,required:{'type':'object','properties':properties,'required':required,'additionalProperties':False}
  input_schema=obj({'query':{'type':'string','minLength':1,'maxLength':200},'limit':{'type':'integer','minimum':1,'maximum':10}},['query'])
  output_schema=obj({'query':{'type':'string'},'items':{'type':'array','maxItems':100,'items':obj({'sku':{'type':'string'},'name':{'type':'string'},'stock':{'type':'integer','minimum':0}},['sku','name','stock'])},'total_stock':{'type':'integer','minimum':0}},['query','items','total_stock'])
  spec={'account_id':'typed','name':'typed-catalog','description':'Typed catalog result checked outside authored Go','mode':'http','read_only':True,'requires_auth':False,'transport':'broker','operations':['catalog.lookup'],'timeout_seconds':5,'allowed_origins':[origin],'source':(ROOT/'examples/brokercatalog/workflow.go').read_text(),'evidence':refs,'input_schema':input_schema,'output_schema':output_schema}
  bad=copy.deepcopy(spec);bad['input_schema']['pattern']='unsupported';denied('workflow.create','unsupported schema keyword',**bad)
  bad=copy.deepcopy(spec);del bad['output_schema'];denied('workflow.create','declared together',**bad);checks['invalid_contracts_refused']=True
  version=call('workflow.create',**spec);version=call('workflow.build',account_id='typed',version_id=version['id'])
  restrictive=copy.deepcopy(spec);restrictive['name']='restricted-output';restrictive['output_schema']['properties']['query']['enum']=['green','red','absent']
  limited=call('workflow.create',**restrictive);limited=call('workflow.build',account_id='typed',version_id=limited['id'])
  browser=Browser('typed')
  try:browser.navigate();cases=[browser.search(q) for q in ['green','red','absent']]
  finally:browser.stop()
  denied('workflow.validate','input contract',account_id='typed',version_id=version['id'],cases=[dict(cases[0],input={'query':123}),cases[1]])
  wrong=copy.deepcopy(cases);wrong[0]['expected']['total_stock']='wrong';denied('workflow.validate','output contract',account_id='typed',version_id=version['id'],cases=wrong);checks['invalid_validation_cases_refused']=True
  version=call('workflow.validate',account_id='typed',version_id=version['id'],cases=cases);limited=call('workflow.validate',account_id='typed',version_id=limited['id'],cases=cases);assert version['validated'] and limited['validated'];checks['fresh_typed_go_validation']=True
  report.update(version=version,restricted_version=limited,cases=cases)
  before=len(json.loads((state/'state.json').read_text())['jobs'])
  for value in [{},{'query':None},{'query':3},{'query':'blue','extra':True},{'query':'x'*201}]:denied('workflow.run','input contract',account_id='typed',version_id=version['id'],input=value)
  next_time=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(hours=1)).isoformat();denied('schedule.create','input contract',account_id='typed',version_id=version['id'],input={'query':3},next=next_time)
  assert len(json.loads((state/'state.json').read_text())['jobs'])==before and not json.loads((state/'state.json').read_text())['schedules'];checks['invalid_inputs_rejected_before_jobs_and_schedules']=True
  raw='{"account_id":"typed","version_id":"'+version['id']+'","input":{"query":"blue","limit":1.000000000000000001}}'
  request=urllib.request.Request(url+'/v1/call',data=('{"operation":"workflow.run","arguments":'+raw+'}').encode(),headers={'Authorization':'Bearer '+os.environ['WORKFLOW_TOKEN'],'Content-Type':'application/json'})
  try:urllib.request.urlopen(request)
  except urllib.error.HTTPError as e:assert 'input contract' in e.read().decode()
  else:raise AssertionError('API rounded fractional integer')
  checks['api_preserves_fractional_integer_for_validation']=True
  result=subprocess.run([str(binary),'call','--url',url,'workflow.run'],input=raw,capture_output=True,text=True,timeout=30);assert result.returncode!=0 and 'input contract' in result.stderr;checks['cli_preserves_numeric_precision']=True
  request='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"workflow_run","arguments":'+raw+'}}\n'
  result=subprocess.run([str(binary),'mcp','--url',url],input=request,capture_output=True,text=True,check=True,timeout=30);reply=json.loads(result.stdout)['result'];assert reply.get('isError') and 'input contract' in json.dumps(reply);checks['mcp_preserves_numeric_precision']=True
  good=wait_job('typed',call('workflow.run',account_id='typed',version_id=version['id'],input={'query':'blue'}));assert good['state']=='completed';checks['typed_saved_execution']=True
  failed=wait_job('typed',call('workflow.run',account_id='typed',version_id=limited['id'],input={'query':'blue'}));assert failed['state']=='failed' and 'output contract' in failed['error'] and not failed.get('result',{}).get('output');checks['invalid_output_fails_without_publishing_result']=True;report['invalid_output_job']=failed
  promotion=call('workflow.promote',account_id='typed',workflow_name='typed-catalog',version_id=version['id'],expected_revision=0);report['release']=promotion;checks['typed_release_promoted']=True
  sch=call('schedule.create',account_id='typed',version_id=version['id'],input={'query':'green'},next=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(seconds=2)).isoformat())
  for _ in range(150):
   current=call('schedule.get',account_id='typed',schedule_id=sch['id'])
   if current.get('last_job'):break
   time.sleep(.1)
  else:raise AssertionError('Typed schedule did not launch')
  scheduled=wait_job('typed',call('job.get',account_id='typed',job_id=current['last_job']));assert scheduled['state']=='completed';checks['typed_schedule_execution']=True
  process.terminate();process.wait(45);launch()
  got=call('workflow.get',account_id='typed',version_id=version['id']);assert got['spec']['input_schema']==input_schema and got['spec']['output_schema']==output_schema
  normal=wait_job('typed',call('workflow.run',account_id='typed',workflow_name='typed-catalog',input={'query':'green'}));assert normal['state']=='completed';checks['typed_release_and_contracts_survive_restart']=True
  denied('workflow.run','input contract',account_id='typed',workflow_name='typed-catalog',input={'query':3});checks['named_release_enforces_contract']=True
  # A separately authored regression uses absent contracts to check compatibility.
  legacy=copy.deepcopy(spec);legacy.pop('input_schema');legacy.pop('output_schema');legacy['name']='legacy-catalog'
  old=call('workflow.create',**legacy);old=call('workflow.build',account_id='typed',version_id=old['id'])
  browser=Browser('typed')
  try:browser.navigate();legacy_cases=[browser.search(q) for q in ['pen','notebook']]
  finally:browser.stop()
  old=call('workflow.validate',account_id='typed',version_id=old['id'],cases=legacy_cases);assert old['validated'];legacy_job=wait_job('typed',call('workflow.run',account_id='typed',version_id=old['id'],input={'query':'blue'}));assert legacy_job['state']=='completed';checks['legacy_json_workflow_remains_usable']=True
  report['status']='passed'
 finally:
  if process and process.poll() is None:process.terminate();process.wait(45)
  log.close();report['race_detector_reported_errors']='DATA RACE' in (state/'service.log').read_text()
  if report['status']!='passed':report['status']='failed'
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  args.output.write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed' and not report['race_detector_reported_errors'];print(json.dumps({'status':'passed','checks':len(checks),'fresh_typed_cases':len(cases)}))
if __name__=='__main__':main()
