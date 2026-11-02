#!/usr/bin/env python3
"""Controlled Cua + approved Go write/reconciliation regression, never production.
Creates seven fake reservations in the local SQLite fixture. This reuses source
already authored from observed Cua evidence; it is not a trace-to-Go compiler.
"""
import argparse,json,pathlib,time,urllib.request,uuid
from client import call,ROOT
from verify_fixture import Browser,wait_job
ORIGIN='http://127.0.0.1:7321'
class Reservations(Browser):
 def navigate(self,path='/'):return self.action('browser_navigate',url=ORIGIN+path)
 def type(self,name,text):
  refs=self.snap()['result']['refs'];ref=next(r['ref'] for r in refs if r['role']=='textbox' and r['name']==name);return self.action('browser_type',ref=ref,text=text,replace=True)
 def reserve(self,sku,quantity):
  self.type('Product code',sku);self.type('Quantity',quantity);self.click('Create fake reservation');return self.outcome({'sku':sku,'quantity':quantity})
 def outcome(self,fields):
  for _ in range(30):
   snap=self.snap()
   for ref in snap['result']['content_refs']:
    name=ref.get('name') or ''
    if name.startswith('{'):
     value=json.loads(name)
     if value.get('fields')==fields and 'idempotency_key' not in value:return {'input':fields,'expected':value,'outcome_evidence':snap['evidence_ref']}
   time.sleep(.1)
  raise RuntimeError('No matching visible result')
def fixture(path,post=False):
 with urllib.request.urlopen(urllib.request.Request(ORIGIN+path,data=b'' if post else None),timeout=5) as response:return json.load(response)
def approve(account,job):
 assert job['state']=='needs-approval' and not job.get('transaction'),job
 return wait_job(account,call('job.approve',account_id=account,job_id=job['id'],plan_digest=job['approval_plan']['digest']))
def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path,default=ROOT/'outputs/transaction-regression.json');args=p.parse_args()
 suffix=uuid.uuid4().hex[:10];a='transaction-'+suffix;env='transaction-env-'+suffix;before=fixture('/fixture/stats');fixture('/fixture/reveal',True)
 rule={'id':'reservation.create','url':ORIGIN+'/reservations','method':'POST','network':'loopback','read_only':False,'auth':True,'max_calls':1,'max_response_bytes':4096,'write':{'verify_url':ORIGIN+'/receipts','fields':{'sku':{'required':True,'max_bytes':5,'pattern':'P-201|F-301'},'quantity':{'required':True,'max_bytes':1,'pattern':'[1-3]'}}}}
 call('environment.put',id=env,kind='browser',origins=[ORIGIN],http_rules=[rule]);call('account.put',id=a,environment_id=env,principals=[],expected_identity='fixture-alice',identity_url=ORIGIN+'/identity',sign_in_url=ORIGIN+'/')
 b=Reservations(a);discovery=b.run
 try:
  b.navigate();b.click('Sign in as fixture-alice');b.handoff();observed=b.reserve('P-201','1')
  requests=call('evidence.search',account_id=a,run_id=discovery,kind='Network.requestWillBeSent',limit=200)['events'];refs=[r['run_id']+'/'+r['id'] for r in requests if r['data'].get('url')==ORIGIN+'/reservations'];assert refs
 finally:b.stop()
 v=call('workflow.create',account_id=a,name='controlled-reservation-'+suffix,description='One fake reservation with fixed fields and independent receipt verification',mode='http',read_only=False,requires_auth=True,transport='broker',operations=['reservation.create'],allowed_origins=[ORIGIN],timeout_seconds=20,source=(ROOT/'examples/transactions/workflow.go').read_text(),evidence=refs)
 v=call('workflow.build',account_id=a,version_id=v['id']);b=Reservations(a);fresh=b.run
 try:
  b.navigate();b.click('Sign in as fixture-alice');b.handoff();cases=[b.reserve('P-201','2'),b.reserve('F-301','1')]
 finally:b.stop()
 baseline=fixture('/fixture/stats');jobs=call('workflow.validate',account_id=a,version_id=v['id'],cases=cases);assert fixture('/fixture/stats')['post_attempts']==baseline['post_attempts']
 validated=[]
 for j in jobs:
  done=approve(a,j);assert done['state']=='completed' and done['validation']['match'],done;validated.append(done)
 v=call('workflow.get',account_id=a,version_id=v['id']);assert v['validated']
 job=approve(a,call('workflow.run',account_id=a,version_id=v['id'],input={'sku':'F-301','quantity':'2'}));assert job['state']=='completed',job
 before_fault=fixture('/fixture/stats');fixture('/fixture/fault',True)
 uncertain=approve(a,call('workflow.run',account_id=a,version_id=v['id'],input={'sku':'P-201','quantity':'3'}));assert uncertain['state']=='needs-reconciliation',uncertain
 after_fault=fixture('/fixture/stats');assert after_fault['post_attempts']==before_fault['post_attempts']+1
 try:call('job.reconcile',account_id=a,job_id=uncertain['id'])
 except RuntimeError as e:assert 'absence is not proof' in str(e)
 else:raise AssertionError('Unavailable receipt falsely resolved')
 try:call('workflow.run',account_id=a,version_id=v['id'],input=uncertain['input'])
 except RuntimeError as e:assert 'unresolved' in str(e)
 else:raise AssertionError('Equivalent unresolved replacement admitted')
 fixture('/fixture/expire',True);takeover=call('job.takeover',account_id=a,job_id=uncertain['id']);b=Reservations(a,takeover['run_id']);recovery_run=b.run
 try:
  b.click('Sign in as fixture-bob')
  try:call('job.continue',account_id=a,job_id=uncertain['id'])
  except RuntimeError as e:assert 'wrong active account' in str(e)
  else:raise AssertionError('Wrong identity accepted')
  b.click('Sign in as fixture-alice');fixture('/fixture/reveal',True);reconciled=call('job.continue',account_id=a,job_id=uncertain['id']);assert reconciled['state']=='reconciled' and reconciled['id']==uncertain['id'];b.stopped=True
 finally:
  if not b.stopped:b.stop()
 after_recovery=fixture('/fixture/stats');assert after_recovery['post_attempts']==after_fault['post_attempts'] and after_recovery['records']==after_fault['records']
 b=Reservations(a);receipt_run=b.run
 try:
  b.navigate();b.click('Sign in as fixture-alice');b.type('Receipt key',uncertain['id']);b.click('Check receipt');receipt_outcome=b.outcome(uncertain['input'])
 finally:b.stop()
 assert after_recovery['records']==before['records']+7,(before,after_recovery)
 report={'controlled_fixture':True,'account_id':a,'discovery_run':discovery,'discovery_observation':observed,'validation_run':fresh,'version':v,'validation_jobs':validated,'normal_execution':job,'uncertain_job':uncertain,'reconciled_job':reconciled,'recovery_run':recovery_run,'receipt_cua_run':receipt_run,'receipt_cua_outcome':receipt_outcome,'wrong_identity_rejected':True,'unresolved_replacement_refused':True,'validation_requires_approval':True,'before':before,'after_fault':after_fault,'after_recovery':after_recovery,'submitted_reservations':7,'reconciliation_submissions':0}
 args.output.parent.mkdir(parents=True,exist_ok=True);args.output.write_text(json.dumps(report,indent=2));print(json.dumps({'report':str(args.output),'version':v['id'],'fresh_cases':len(cases),'reconciliation_submissions':0,'state':reconciled['state']},indent=2))
if __name__=='__main__':main()
