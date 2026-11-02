#!/usr/bin/env python3
"""Check real Cua named-profile cookie reuse without returning cookie values."""
import json,uuid,subprocess,re,hashlib,pathlib,sqlite3
from client import call,ROOT
from verify_fixture import Browser

def profile(account,run):
 record=call('capture.get',account_id=account,run_id=run)
 command=subprocess.check_output(['/bin/ps','-ww','-p',str(record['process_id']),'-o','command='],text=True)
 match=re.search(r'--user-data-dir=(.+?) --',command)
 if not match:raise RuntimeError('No profile path on the attested browser process')
 return pathlib.Path(match.group(1).strip('"'))
def disk_summary(path):
 for candidate in [path/'Default/Network/Cookies',path/'Default/Cookies']:
  if candidate.exists():
   try:
    with sqlite3.connect(candidate.as_uri()+'?mode=ro',uri=True) as db:
     count=db.execute("select count(*) from cookies where name='fixture_session'").fetchone()[0]
    return {'database_present':True,'fixture_cookie_rows':count}
   except sqlite3.Error as error:return {'database_present':True,'error':str(error)}
 return {'database_present':False}
def main():
 suffix=uuid.uuid4().hex[:10];account='persist-'+suffix;env='persist-browser-'+suffix
 call('environment.put',id=env,kind='browser',profile='workflow-persist-'+suffix,origins=['http://127.0.0.1:7320'])
 call('account.put',id=account,environment_id=env,expected_identity='fixture-alice',identity_url='http://127.0.0.1:7320/api/whoami',sign_in_url='http://127.0.0.1:7320/private')
 browser=Browser(account);initial_path=profile(account,browser.run)
 try:browser.navigate('/private');browser.click('Sign in as fixture-alice');initial=browser.handoff()
 finally:initial_shutdown=browser.stop()
 initial_disk=disk_summary(initial_path)
 results=[]
 for _ in range(3):
  browser=Browser(account);path=profile(account,browser.run)
  try:
   browser.navigate('/private')
   try:verification=browser.handoff();result={'run_id':browser.run,'authenticated':True,'identity':verification['identity']}
   except RuntimeError as error:result={'run_id':browser.run,'authenticated':False,'error':str(error)}
   result['same_profile_directory']=path==initial_path;result['profile_path_sha256']=hashlib.sha256(str(path).encode()).hexdigest();results.append(result)
  finally:browser.stop()
 report={'controlled_fixture':True,'driver_version':'0.37.0','cookie_type':'HttpOnly; SameSite=Strict; Max-Age=600','client_shutdown':initial_shutdown.get('profile_shutdown',{'method':'end_session then stdin EOF'}),'initial_identity':initial['identity'],'initial_cookie_database_after_shutdown':initial_disk,'reopens':results,'all_reopens_authenticated':all(r['authenticated'] for r in results),'scope':'Only this issued cookie/profile/runtime/host combination; not arbitrary authentication or session-only-cookie persistence'}
 path=ROOT/'outputs/profile-persistence-checks.json';path.write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
if __name__=='__main__':main()
