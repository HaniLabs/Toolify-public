#!/usr/bin/env python3
"""Real Cua/CDP dependency discovery and independently authored Go regression.
The fixture exposes public, expiring lookup IDs. It has no account credentials
or irreversible transactions. The analyzer never generates or executes code.
"""
import argparse,json,pathlib,urllib.error,urllib.request,uuid
from client import call,ROOT
from verify_fixture import Browser,wait_job
ORIGIN='http://127.0.0.1:7322'
class ChainBrowser(Browser):
 def navigate(self,path='/'):return self.action('browser_navigate',url=ORIGIN+path)
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/operation-discovery-regression.json');args=p.parse_args()
 suffix=uuid.uuid4().hex[:10];account='chain-'+suffix;environment='chain-env-'+suffix
 rules=[{'id':'catalog.select','url':ORIGIN+'/api/select','method':'GET','network':'loopback','auth':False,'read_only':True,'query':{'q':{'required':True,'max_bytes':100}},'max_calls':1,'max_response_bytes':4096},{'id':'catalog.result','url':ORIGIN+'/api/result','method':'GET','network':'loopback','auth':False,'read_only':True,'query':{'selection_id':{'required':True,'max_bytes':34,'pattern':'selection-[a-f0-9]{24}'}},'max_calls':1,'max_response_bytes':65536}]
 call('environment.put',id=environment,kind='browser',origins=[ORIGIN],http_rules=rules);call('account.put',id=account,environment_id=environment,principals=[])
 browser=ChainBrowser(account);discovery=browser.run
 try:browser.navigate();observed=[browser.search(q) for q in ['blue','notebook']]
 finally:browser.stop()
 analysis=call('operations.discover',account_id=account,run_id=discovery)
 dependencies=analysis['dependency_candidates'];assert len(dependencies)==1,analysis
 dependency=dependencies[0];assert dependency['status']=='inferred' and dependency['distinct_values']==2 and len(dependency['matches'])==2
 assert dependency['source_operation']=='GET '+ORIGIN+'/api/select' and dependency['target_operation']=='GET '+ORIGIN+'/api/result'
 refs=sorted({v for match in dependency['matches'] for k,v in match.items() if k.endswith('_evidence')})
 version=call('workflow.create',account_id=account,name='fresh-catalog-chain-'+suffix,description='Fetch a fresh selection ID, then retrieve its catalog outcome',mode='http',read_only=True,requires_auth=False,transport='broker',operations=['catalog.select','catalog.result'],timeout_seconds=10,source=(ROOT/'examples/lookupchain/workflow.go').read_text(),evidence=refs,allowed_origins=[ORIGIN]);version=call('workflow.build',account_id=account,version_id=version['id'])
 browser=ChainBrowser(account);validation_run=browser.run
 try:browser.navigate();cases=[browser.search(q) for q in ['green','pen','absent']]
 finally:browser.stop()
 version=call('workflow.validate',account_id=account,version_id=version['id'],cases=cases);assert version['validated']
 with urllib.request.urlopen(urllib.request.Request(ORIGIN+'/fixture/expire',data=b'')) as response:assert json.load(response)['expired']
 stale=next(c for c in analysis['candidates'] if c['endpoint'].endswith('/result'))['observed_parameters']['selection_id'][0]
 try:urllib.request.urlopen(ORIGIN+'/api/result?selection_id='+stale)
 except urllib.error.HTTPError as error:assert error.code==410;stale_status=error.code
 else:raise AssertionError('Recorded selection was accepted after expiry')
 job=wait_job(account,call('workflow.run',account_id=account,version_id=version['id'],input={'query':'blue'}));assert job['state']=='completed',job;assert job['result']['broker']['calls']=={'catalog.select':1,'catalog.result':1}
 assert job['result']['output']==observed[0]['expected']
 report={'controlled_fixture':True,'account_id':account,'discovery_run':discovery,'observed':observed,'analysis':analysis,'version':version,'validation_run':validation_run,'cases':cases,'execution':job,'stale_selection_status':stale_status,'scope':'Public lookup IDs and one controlled two-request prerequisite, not production authentication or general causality'}
 args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(json.dumps(report,indent=2));print(json.dumps({'report':str(args.output),'version':version['id'],'dependency_matches':len(dependency['matches']),'fresh_cases':len(cases),'stale_selection_status':stale_status,'execution':job['state']},indent=2))
if __name__=='__main__':main()
