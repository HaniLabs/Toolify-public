#!/usr/bin/env python3
"""Actual mitmproxy/Go evidence and Cua Android network capture checks.
Internal collector integration proof; not a public product capability.
"""
import argparse,asyncio,base64,datetime,hashlib,http.client,http.server,json,os,pathlib,shutil,subprocess,threading,urllib.parse,uuid,xml.etree.ElementTree as ET
from verify_android_apps import LocalService,seed_environment
from verify_android_workflows import node
from client import ROOT
PACKAGE='org.workflow.networkfixture';APK=ROOT/'work/android/network-fixture/input-fixture.apk'
SECRET='controlled-fixture-private-value'
class Origin:
 def __init__(self):
  self.requests=[];parent=self
  class Handler(http.server.BaseHTTPRequestHandler):
   def log_message(self,*args):pass
   def do_POST(self):self.do_GET()
   def do_GET(self):
    u=urllib.parse.urlsplit(self.path);q=urllib.parse.parse_qs(u.query).get('q',[''])[0];parent.requests.append((self.command,self.path))
    body=self.rfile.read(int(self.headers.get('Content-Length','0')))
    items=[{'name':n,'stock':v} for n,v in [('Green tea',8),('Black tea',3),('Coffee beans',5),('Ceramic mug',2)] if q.lower() in n.lower()]
    raw=b'x'*70000 if u.path=='/large' else body if self.command=='POST' else json.dumps({'query':q,'items':items,'total_stock':sum(i['stock'] for i in items)}).encode()
    self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Set-Cookie','fixture='+SECRET+'; HttpOnly');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
  self.server=http.server.ThreadingHTTPServer(('127.0.0.1',7345),Handler);self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
 def close(self):self.server.shutdown();self.server.server_close();self.thread.join()
class Observer:
 def __init__(self,path):self.path=path;self.process=None;self.ready=None
 async def start(self):
  self.path.mkdir();self.log=(self.path/'runner.log').open('w');self.process=await asyncio.create_subprocess_exec(str(ROOT/'work/verify-http-proxy'),stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=self.log)
  self.process.stdin.write((json.dumps({'state':str(self.path),'config':{'origins':['http://10.0.2.2:7345'],'emulator_host_alias':True}})+'\n').encode());await self.process.stdin.drain();self.ready=json.loads(await asyncio.wait_for(self.process.stdout.readline(),35));return self.ready
 async def call(self,op,ident=''):
  self.process.stdin.write((json.dumps({'Op':op,'ID':ident})+'\n').encode());await self.process.stdin.drain();raw=await asyncio.wait_for(self.process.stdout.readline(),25)
  if not raw:raise RuntimeError('Collector runner exited')
  return json.loads(raw)
 async def stop(self):
  result=await self.call('stop');await asyncio.wait_for(self.process.wait(),20);assert self.process.returncode==0;self.log.close();return result
 def request(self,method,path,headers=None,body=None):
  host,port=self.ready['listen'].split(':');c=http.client.HTTPConnection(host,int(port),timeout=10)
  try:c.request(method,path,body=body,headers=headers or {});r=c.getresponse();return r.status,r.read()
  finally:c.close()
 async def events(self,count):
  for _ in range(30):
   rows=await self.call('events')
   if len(rows)>=count:return rows
   await asyncio.sleep(.1)
  raise AssertionError('Missing HTTP observations')
def assert_closed(address):
 import socket
 host,port=address.split(':')
 try:
  with socket.create_connection((host,int(port)),timeout=.5):raise AssertionError('Proxy listener retained')
 except (ConnectionRefusedError,TimeoutError,OSError):pass
async def main():
 parser=argparse.ArgumentParser();parser.add_argument('--without-android',action='store_true');args=parser.parse_args();os.umask(0o077)
 state=ROOT/'work'/('http-capture-'+uuid.uuid4().hex[:10]);state.mkdir();origin=Origin();observer=None;service=None;run=None;home=None
 report={'started_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'scope':'Internal mitmproxy HTTP collector, encrypted evidence and controlled Cua Android network fixture; no product capture integration, authentication, TLS interception or app/process attribution','status':'running','state_directory':str(state),'checks':{}};checks=report['checks']
 try:
  observer=Observer(state/'transport');await observer.start();url='http://10.0.2.2:7345/catalog?q=tea&access_token='+SECRET
  await observer.call('begin','controlled-request-window');status,body=await asyncio.to_thread(observer.request,'GET',url,{'Authorization':'Bearer '+SECRET});await observer.call('end','controlled-request-window');assert status==200 and json.loads(body)['total_stock']==11
  rows=await observer.events(1);raw=await observer.call('raw',rows[0]['id']);assert raw['server_address']==['127.0.0.1',7345] and raw['server_peer'][0]=='127.0.0.1';assert SECRET in raw['url'];assert base64.b64decode(raw['response']['body_base64'])==body
  assert SECRET not in json.dumps(rows) and all('process_id' not in e for e in rows);assert rows[0]['links'][0]['status']=='inferred'
  checks['actual_http_alias_and_protected_content']=True;checks['unknown_process_and_inferred_action_attribution']=True
  count=len(origin.requests)
  assert (await asyncio.to_thread(observer.request,'GET','http://127.0.0.1:7345/foreign'))[0]==403
  assert (await asyncio.to_thread(observer.request,'CONNECT','127.0.0.1:7345'))[0]==403
  assert (await asyncio.to_thread(observer.request,'GET','http://10.0.2.2:7345/catalog',{'Upgrade':'websocket','Connection':'Upgrade'}))[0]==403
  assert len(origin.requests)==count;checks['outside_origin_connect_upgrade_refused']=True
  private=json.dumps({'password':SECRET}).encode();assert (await asyncio.to_thread(observer.request,'POST','http://10.0.2.2:7345/echo',{'Content-Type':'application/json'},private))==(200,private)
  assert (await asyncio.to_thread(observer.request,'GET','http://10.0.2.2:7345/large'))==(200,b'x'*70000)
  rows=await observer.events(3);raws=[await observer.call('raw',v['id']) for v in rows];assert any(v['response'].get('body_omitted') for v in raws);assert any(v['method']=='POST' and base64.b64decode(v['request']['body_base64'])==private for v in raws)
  assert SECRET not in json.dumps(rows);journal=(observer.path/'evidence/events.jsonl').read_text();assert SECRET not in journal
  for p in (observer.path/'evidence').rglob('*'):
   if p.is_file():assert SECRET.encode() not in p.read_bytes()
  checks['request_body_and_stream_omission_accounted']=True;checks['originals_encrypted_at_rest']=True
  end=await observer.stop();assert end['coverage']['missing']['body_omitted']>=1;assert_closed(observer.ready['listen']);report['transport_coverage']=end['coverage'];checks['normal_drain_listener_exit']=True;observer=None
  # Crash only this verifier-owned Go parent; its helper must detect pipe EOF.
  crash=Observer(state/'parent-loss');await crash.start();crash.process.kill();await crash.process.wait()
  for _ in range(60):
   result=subprocess.run(['/bin/ps','-p',str(crash.ready['helper_pid']),'-o','stat='],capture_output=True,text=True)
   if result.returncode!=0 or result.stdout.strip().startswith('Z'):break
   await asyncio.sleep(.25)
  else:raise AssertionError('Helper survived parent loss')
  assert_closed(crash.ready['listen']);crash.log.close();checks['parent_loss_stops_owned_proxy']=True
  if not args.without_android:
   print('Starting real Cua network capture',flush=True);observer=Observer(state/'android-network');await observer.start()
   service=LocalService(state/'product','',binary=ROOT/'work/workflow',request_timeout=395);await service.start();digest=hashlib.sha256(APK.read_bytes()).hexdigest()
   await service.call('android.app.import',source_path=str(APK),sha256=digest,package=PACKAGE)
   port=observer.ready['listen'].split(':')[1];await service.call('environment.put',id='device',kind='android-emulator',android_package=PACKAGE,android_apk_sha256=digest,android_http_proxy={'kind':'http','address':'10.0.2.2:'+port})
   await service.call('account.put',id='device',environment_id='device');home=seed_environment(service.root,'device')
   async def call(op,**kw):return await service.call(op,account_id='device',**kw)
   async def action(tool,**kw):return await call('capture.action',run_id=run,tool=tool,arguments=kw)
   async def observe():
    v=await action('android_snapshot');assert v['result']['interaction_available'];raw=await call('evidence.artifact',event_ref=v['artifacts'][0]);return v,ET.fromstring(raw['text'])
   async def tap(label):
    v,tree=await observe();return await action('android_tap',snapshot_id=v['result']['snapshot_id'],ref=node(tree,label).get('workflow-ref'))
   start=await call('capture.start');run=start['run_id'];await asyncio.sleep(30);await action('android_launch');outcomes=[]
   for query in ['tea','coffee']:
    print('Cua HTTP outcome: '+query,flush=True);await tap('Reset query');await tap('Catalog query');v,tree=await observe();await action('android_type',snapshot_id=v['result']['snapshot_id'],ref=node(tree,'Catalog query').get('workflow-ref'),text=query);submitted=await tap('Search catalog')
    for _ in range(5):
     v,tree=await observe();value=node(tree,'Catalog result').get('text')
     if value!='Loading':break
     await asyncio.sleep(1)
    value=json.loads(value);assert value['query']==query;rows=await observer.events(len(outcomes)+1);matches=[]
    for event in rows:
     raw=await observer.call('raw',event['id'])
     if urllib.parse.parse_qs(urllib.parse.urlsplit(raw['url']).query).get('q')==[query]:matches.append((event,raw))
    assert len(matches)==1;event,raw=matches[0];assert json.loads(base64.b64decode(raw['response']['body_base64']))==value
    assert not event.get('links') and 'process_id' not in event
    outcomes.append({'query':query,'output':value,'ui_evidence':v['evidence_ref'],'network_event':event['id'],'submit_action_id':submitted['action_id'],'relationship':'controlled changed-input/result comparison; no causal or process attribution'})
   checks['two_real_cua_ui_decoded_http_comparisons']=True;report['outcomes']=outcomes;report['android_run']=run;report['network_run']=observer.ready['run_id']
   await call('capture.stop',run_id=run);record=await call('capture.get',run_id=run);assert record['state']=='completed' and not record.get('cleanup_error');run=None
   network_rows=await observer.call('events');assert SECRET not in json.dumps(network_rows);report['network_coverage']=(await observer.stop())['coverage'];assert_closed(observer.ready['listen']);observer=None;checks['android_capture_and_proxy_cleanup']=True
   # Export actual redacted external events through the pinned Bench recorder.
   (state/'network-events.json').write_text(json.dumps(network_rows))
   bench=await asyncio.to_thread(subprocess.run,[str(ROOT/'work/venv/bin/python'),str(ROOT/'scripts/export_http_capture_check.py'),str(state/'network-events.json'),str(state/'bench-network')],capture_output=True,text=True,check=True,timeout=90);report['bench']=json.loads(bench.stdout);checks['real_external_events_bench_roundtrip']=True
  report['status']='passed'
 except BaseException as error:
  report['status']='failed';report['failure_type']=type(error).__name__;raise
 finally:
  cleanup_errors=[]
  if run and service:
   try:await service.call('capture.stop',account_id='device',run_id=run)
   except Exception as error:cleanup_errors.append('capture-stop:'+type(error).__name__)
  if observer:
   try:await observer.stop()
   except Exception as error:cleanup_errors.append('collector-stop:'+type(error).__name__)
  if service:
   await service.stop();service.log.close();records=json.loads((service.root/'state.json').read_text()).get('captures',{}).values()
   if home and all(c['state']=='completed' and not c.get('cleanup_error') for c in records):shutil.rmtree(home);checks['owned_avd_removed_after_cleanup']=True
  if cleanup_errors:report['status']='failed';report['cleanup_errors']=cleanup_errors
  origin.close();report['finished_at']=datetime.datetime.now(datetime.timezone.utc).isoformat();name='http-capture-transport-checks.json' if args.without_android else 'http-capture-checks.json';(ROOT/'outputs'/name).write_text(json.dumps(report,indent=2)+'\n')
 assert report['status']=='passed',report.get('cleanup_errors')
 print(json.dumps({'status':report['status'],'checks':len(checks)}))
if __name__=='__main__':asyncio.run(main())
