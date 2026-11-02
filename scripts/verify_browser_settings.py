#!/usr/bin/env python3
"""Actual Cua page observations of persisted owned-browser configuration."""
import json, os, socket, subprocess, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from client import call, ROOT

HTML=b'''<!doctype html><meta charset="utf-8"><title>Browser settings fixture</title>
<style>body{font:18px system-ui;margin:20px}pre{white-space:pre-wrap}button{font:inherit}</style>
<h1>Browser settings observation</h1><button id="refresh">Observe settings</button><pre id="result"></pre>
<script>
function observe(){document.getElementById('result').textContent=JSON.stringify({width:innerWidth,height:innerHeight,scale:devicePixelRatio,timezone:Intl.DateTimeFormat().resolvedOptions().timeZone,locale:Intl.NumberFormat().resolvedOptions().locale,dark:matchMedia('(prefers-color-scheme: dark)').matches,number:new Intl.NumberFormat().format(1234.5),language:navigator.language,outerWidth,outerHeight})}
document.getElementById('refresh').onclick=observe;observe();
</script>'''
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Content-Length',str(len(HTML)));self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(HTML)
 def log_message(self,*args):pass

def main():
 state=ROOT/'work'/('browser-settings-'+uuid.uuid4().hex[:10]);state.mkdir(mode=0o700)
 server=ThreadingHTTPServer(('127.0.0.1',0),Handler);threading.Thread(target=server.serve_forever,daemon=True).start()
 origin=f'http://127.0.0.1:{server.server_port}'
 with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
 saved={k:os.environ.get(k) for k in ['WORKFLOW_URL','WORKFLOW_TOKEN']}
 os.environ['WORKFLOW_URL']=f'http://127.0.0.1:{port}'
 log=(state/'service.log').open('w');process=None;active=None
 report={'scope':'actual Cua browser; controlled page on macOS; page settings, not OS settings','state_directory':str(state),'runs':[]}
 def start():
  p=subprocess.Popen([str(ROOT/'work/workflow-browser-settings'),'serve','--state',str(state),'--addr',f'127.0.0.1:{port}','--go',str(ROOT/'work/tools/go/bin/go'),'--cua',str(ROOT/'work/venv/bin/cua-driver')],stdout=log,stderr=log)
  for _ in range(100):
   try:os.environ['WORKFLOW_TOKEN']=(state/'owner.token').read_text().strip();call('capabilities');return p
   except Exception:
    if p.poll() is not None:raise RuntimeError('Service exited')
    time.sleep(.1)
  raise RuntimeError('Service readiness timeout')
 settings=[{'viewport':{'width':840,'height':600,'device_scale_factor':2},'window':{'width':1000,'height':560},'timezone':'Asia/Tokyo','locale':'ja-JP','color_scheme':'dark'}, {'viewport':{'width':920,'height':640,'device_scale_factor':1},'window':{'width':1100,'height':570},'timezone':'Europe/Paris','locale':'fr-FR','color_scheme':'light'}]
 try:
  process=start()
  for i,setting in enumerate(settings):
   call('environment.put',id=f'env-{i}',kind='browser',profile='settings-'+uuid.uuid4().hex[:10],origins=[origin],browser_settings=setting)
   call('account.put',id=f'account-{i}',environment_id=f'env-{i}')
  for i in [0,1,0]:
   account=f'account-{i}';setting=settings[i]
   if len(report['runs'])==2:
    process.terminate();process.wait(timeout=20);process=start();report['service_restart']=True
   start_result=call('capture.start',account_id=account);active=(account,start_result['run_id'])
   def action(tool,**args):return call('capture.action',account_id=account,run_id=active[1],tool=tool,arguments=args)
   action('browser_navigate',url=origin)
   snap=action('get_browser_state',snapshot_format='semantic_v2')
   refs=snap['result']['refs'];ref=next(r['ref'] for r in refs if r['role']=='button' and r['name']=='Observe settings')
   action('browser_click',ref=ref)
   snap=action('get_browser_state',snapshot_format='semantic_v2',include_screenshot=True)
   observed=next(json.loads(r['name']) for r in snap['result']['content_refs'] if isinstance(r.get('name'),str) and r['name'].startswith('{'))
   assert observed['width']==setting['viewport']['width'] and observed['height']==setting['viewport']['height'],observed
   assert observed['scale']==setting['viewport']['device_scale_factor'],observed
   assert observed['timezone']==setting['timezone'] and observed['locale']==setting['locale'],observed
   assert observed['dark']==(setting['color_scheme']=='dark'),observed
   receipt=start_result['capabilities']['browser_settings'];assert receipt['requested']==setting,receipt
   events=call('evidence.search',account_id=account,run_id=active[1],kind='capture.start',limit=10)['events']
   assert events[0]['data']['browser_settings']['requested']==setting
   images=snap['images'];assert len(images)==1,snap
   artifact=call('evidence.artifact',account_id=account,event_ref=images[0])
   # Artifact content is returned only through the explicit owner retrieval path.
   report['runs'].append({'account_id':account,'run_id':active[1],'settings_receipt':receipt,'page_observation':observed,'outcome_evidence':snap['evidence_ref'],'image_artifact':images[0],'image_metadata':{k:v for k,v in artifact.items() if k not in ['base64','data','text']}})
   call('capture.stop',account_id=account,run_id=active[1]);record=call('capture.get',account_id=account,run_id=active[1]);assert record['state']=='completed' and not record.get('cleanup_error'),record
   report['runs'][-1]['capture']=record;active=None
  report['status']='passed'
 finally:
  if active:
   try:call('capture.stop',account_id=active[0],run_id=active[1])
   except Exception:pass
  if process and process.poll() is None:process.terminate();process.wait(timeout=20)
  server.shutdown();log.close()
  for k,v in saved.items():
   if v is None:os.environ.pop(k,None)
   else:os.environ[k]=v
  (ROOT/'outputs/browser-settings-checks.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps({'status':report['status'],'runs':len(report['runs'])}))
if __name__=='__main__':main()
