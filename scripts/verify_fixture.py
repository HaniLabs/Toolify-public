#!/usr/bin/env python3
"""Real Cua/CDP regression against the controlled fixture; uses an already authored source.
This harness is not an LLM author or trace-to-Go compiler. The product's authoring
interface is workflow.create, supplied by the agent after inspecting evidence.
"""
import argparse,json,pathlib,time,uuid
from client import call,ROOT

def wait_job(account,job):
 for _ in range(200):
  job=call('job.get',account_id=account,job_id=job['id'])
  if job['state'] not in ['queued','running']:return job
  time.sleep(.05)
 raise RuntimeError('Job did not settle')
class Browser:
 def __init__(self,account,run=None,input_route=None):self.input_route=input_route;self.account=account;self.run=run or call('capture.start',account_id=account)['run_id'];self.stopped=False
 def action(self,tool,**arguments):return call('capture.action',account_id=self.account,run_id=self.run,tool=tool,arguments=arguments)
 def snap(self):return self.action('get_browser_state',snapshot_format='semantic_v2')
 def click(self,name):
  refs=self.snap()['result']['refs'];ref=next(r['ref'] for r in refs if r['role']=='button' and r['name']==name);return self.action('browser_click',ref=ref,**({'input_route':self.input_route} if self.input_route else {}))
 def navigate(self,path='/'):return self.action('browser_navigate',url='http://127.0.0.1:7320'+path)
 def sign_in(self,identity):
  self.click('Sign in as '+identity)
  for _ in range(30):
   snapshot=self.snap()['result']
   if any(node.get('name')=='Signed in as '+identity for node in snapshot.get('content_refs',[])):return
   time.sleep(.1)
  raise RuntimeError('Fixture sign-in did not reach its visible completed state')
 def search(self,query):
  refs=self.snap()['result']['refs'];ref=next(r['ref'] for r in refs if r['role']=='textbox' and r['name']=='Search products');self.action('browser_type',ref=ref,text=query,replace=True);clicked=self.click('Search')
  for _ in range(20):
   snapshot=self.snap()
   for r in snapshot['result']['content_refs']:
    name=r.get('name')
    if isinstance(name,str) and name.startswith('{'):
     value=json.loads(name)
     if value.get('query')==query:return {'input':{'query':query},'expected':value,'outcome_evidence':snapshot['evidence_ref'],'click_action':clicked['action_id']}
   time.sleep(.1)
  raise RuntimeError('No matching visible result')
 def handoff(self):return call('auth.handoff',account_id=self.account,run_id=self.run)
 def expire(self):
  self.click('Expire fixture session')
  # Cua click completion does not imply its asynchronous fetch has settled.
  # Require the actual server response before closing the owned browser.
  for _ in range(30):
   rows=call('evidence.search',account_id=self.account,run_id=self.run,kind='Network.responseReceived',limit=200)['events']
   for row in rows:
    if row['data'].get('url')=='http://127.0.0.1:7320/fixture/expire' and row['data'].get('status')==204:return row['run_id']+'/'+row['id']
   time.sleep(.1)
  raise RuntimeError('Fixture expiry response was not observed before browser shutdown')
 def stop(self):
  if not self.stopped:self.stopped=True;return call('capture.stop',account_id=self.account,run_id=self.run)

def main():
 p=argparse.ArgumentParser();p.add_argument('--input-route',choices=['trusted','dom_event']);p.add_argument('--browser-runtime',choices=['spaces']);p.add_argument('--auth',action='store_true');p.add_argument('--scoped-cookie',action='store_true');p.add_argument('--broker',action='store_true');p.add_argument('--http-proxy');p.add_argument('--host-processes',action='store_true');p.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/fixture-checks.json');args=p.parse_args();suffix=uuid.uuid4().hex[:10];account='fixture-'+suffix;env='browser-'+suffix
 if args.scoped_cookie:args.auth=True;args.broker=True
 rules={'http_rules':[{'id':'catalog.lookup','url':'http://127.0.0.1:7320'+('/private/catalog' if args.auth else '/api/catalog'),'method':'GET','network':'loopback','read_only':True,'auth':args.auth,'query':{'q':{'required':True,'max_bytes':200}},'max_calls':1,'max_response_bytes':65536}]} if args.broker else {}
 if args.http_proxy:
  if not args.broker:raise ValueError('--http-proxy requires --broker')
  rules['http_proxy']={'kind':'socks5','address':args.http_proxy}
 call('environment.put',**({'browser_runtime':args.browser_runtime} if args.browser_runtime else {}),**rules,host_processes=args.host_processes,id=env,kind='browser',profile=('workflow-fixture-'+suffix if args.auth else ''),origins=['http://127.0.0.1:7320'])
 identity={'expected_identity':'fixture-alice','identity_url':'http://127.0.0.1:7320/api/whoami','sign_in_url':'http://127.0.0.1:7320/private'} if args.auth else {}
 if args.scoped_cookie:identity.update(credential_mode='scoped-cookie',cookie_policy={'cookies':[{'name':'fixture_session','domain':'127.0.0.1','path':'/'}],'identity_claim':['identity'],'lifetime_seconds':600})
 call('account.put',id=account,environment_id=env,principals=['fixture-agent'],**identity)
 browser=Browser(account,input_route=args.input_route);discovery=browser.run
 try:
  browser.navigate('/private' if args.auth else '/')
  if args.auth:browser.sign_in('fixture-alice');browser.handoff()
  observed=[browser.search(q) for q in ['blue','notebook']]
  requests=call('evidence.search',account_id=account,run_id=discovery,kind='Network.requestWillBeSent',limit=200)['events']
  refs=[r['run_id']+'/'+r['id'] for r in requests if '/catalog?' in r['data']['url']]
 finally:coverage=browser.stop()
 source=(ROOT/('examples/brokercatalog/workflow.go' if args.broker else 'examples/authcatalog/workflow.go' if args.auth else 'examples/catalog/workflow.go')).read_text()
 transport={'transport':'broker','operations':['catalog.lookup']} if args.broker else {}
 version=call('workflow.create',**transport,account_id=account,name='catalog-'+suffix,description='Regression of agent-authored catalog workflow',mode='http',read_only=True,requires_auth=args.auth,timeout_seconds=5,allowed_origins=['http://127.0.0.1:7320'],evidence=refs,source=source)
 version=call('workflow.build',account_id=account,version_id=version['id']);browser=Browser(account,input_route=args.input_route);fresh_run=browser.run
 try:
  browser.navigate('/private' if args.auth else '/')
  if args.auth:browser.sign_in('fixture-alice');browser.handoff()
  cases=[browser.search(q) for q in ['green','red','absent']]
 finally:fresh_coverage=browser.stop()
 version=call('workflow.validate',account_id=account,version_id=version['id'],cases=cases);assert version['validated']
 job=wait_job(account,call('workflow.run',account_id=account,version_id=version['id'],input={'query':'green'}));assert job['state']=='completed',job
 report={'controlled_fixture':True,'broker_transport':args.broker,'browser_cookie_persistence':'Profile shutdown is reported in capture coverage; cross-reopen cookie/localStorage persistence is checked separately by verify_named_profiles.py','account_id':account,'discovery_run':discovery,'validation_run':fresh_run,'coverage':coverage,'validation_coverage':fresh_coverage,'version':version,'execution':job}
 if args.auth:
  browser=Browser(account,input_route=args.input_route)
  try:browser.navigate('/private');expiry_evidence=browser.expire()
  finally:browser.stop()
  job=wait_job(account,call('workflow.run',account_id=account,version_id=version['id'],input={'query':'red'}));assert job['state']=='needs-sign-in',job;job_id=job['id']
  takeover=call('job.takeover',account_id=account,job_id=job_id);browser=Browser(account,takeover['run_id'],input_route=args.input_route);browser.sign_in('fixture-bob');rejected=False
  try:call('job.continue',account_id=account,job_id=job_id)
  except RuntimeError as error:rejected='wrong active account' in str(error)
  assert rejected;browser.sign_in('fixture-alice');resumed=wait_job(account,call('job.continue',account_id=account,job_id=job_id));assert resumed['state']=='completed' and resumed['id']==job_id
  report['recovery']={'expiry_response_evidence':expiry_evidence,'expired_job':job,'wrong_identity_rejected':rejected,'resumed_job':resumed,'capture_run':browser.run}
 args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(json.dumps(report,indent=2));print(json.dumps({'report':str(args.output),'version':version['id'],'fresh_cases':len(cases),'auth':args.auth,'normal_run_ms':report['execution']['result']['duration_ms']},indent=2))
if __name__=='__main__':main()
