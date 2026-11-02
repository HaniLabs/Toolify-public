"""Controlled fake reservations only. SQLite commits + idempotency + receipt lookup.
Faults deliberately simulate a committed POST whose response/receipt are lost.
No real inventory, payments or accounts. Bind only IPv4 loopback.
"""
import argparse,json,secrets,sqlite3,threading,time
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from urllib.parse import urlparse,parse_qs
SESSIONS={};LOCK=threading.Lock();FAULT=False;HIDDEN=False;POSTS=0
HTML=b'''<!doctype html><meta charset="utf-8"><title>Controlled reservation fixture</title>
<style>body{font:19px system-ui;max-width:900px;margin:40px}button,input{font:inherit;padding:9px;margin:5px}pre{white-space:pre-wrap;background:#eef3f7;padding:20px}</style>
<h1>Fake reservations</h1><p>Controlled local test. No real inventory or payment.</p>
<button id="alice">Sign in as fixture-alice</button><button id="bob">Sign in as fixture-bob</button><span id="identity">Signed out</span>
<p><label for="sku">Product code</label><input id="sku" value="P-201"><label for="quantity">Quantity</label><input id="quantity" value="1"><button id="submit">Create fake reservation</button></p>
<p><label for="key">Receipt key</label><input id="key"><button id="lookup">Check receipt</button></p>
<pre id="result" aria-live="polite">No reservation yet.</pre><pre id="receipt" aria-live="polite">No receipt yet.</pre>
<script>
for(const identity of ['alice','bob'])document.getElementById(identity).onclick=async()=>{const r=await fetch('/fixture/login?identity=fixture-'+identity,{method:'POST'});document.getElementById('identity').textContent='Signed in as '+(await r.json()).identity};
function show(r){document.getElementById('receipt').textContent=JSON.stringify(r,null,2);if(r.status==='committed')document.getElementById('result').textContent=JSON.stringify({identity:r.identity,status:r.status,fields:r.fields},null,2)}
document.getElementById('submit').onclick=async()=>{const key=crypto.randomUUID();document.getElementById('key').value=key;const r=await fetch('/reservations',{method:'POST',headers:{'Content-Type':'application/json','Idempotency-Key':key},body:JSON.stringify({sku:document.getElementById('sku').value,quantity:document.getElementById('quantity').value})});show(await r.json())};
document.getElementById('lookup').onclick=async()=>{const r=await fetch('/receipts?idempotency_key='+encodeURIComponent(document.getElementById('key').value));show(await r.json())};
</script>'''
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def reply(self,status,value,mime='application/json',cookie=None):
  body=value if isinstance(value,bytes) else json.dumps(value).encode();self.send_response(status);self.send_header('Content-Type',mime);self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(body)))
  if cookie:self.send_header('Set-Cookie',cookie)
  self.end_headers();self.wfile.write(body)
 def identity(self):
  cookies=SimpleCookie();cookies.load(self.headers.get('Cookie',''));token=cookies.get('transaction_session');session=SESSIONS.get(token.value) if token else None
  return session[0] if session and session[1]>time.time() else None
 def do_GET(self):
  u=urlparse(self.path)
  if u.path=='/':return self.reply(200,HTML,'text/html')
  if u.path=='/fixture/stats':
   with LOCK,sqlite3.connect(DB) as db:count=db.execute('select count(*) from reservations').fetchone()[0]
   return self.reply(200,{'post_attempts':POSTS,'records':count,'receipts_hidden':HIDDEN})
  identity=self.identity()
  if not identity:return self.reply(401,{'error':'sign in required'})
  if u.path=='/identity':return self.reply(200,{'identity':identity})
  if u.path=='/receipts':
   key=parse_qs(u.query).get('idempotency_key',[''])[0]
   with LOCK,sqlite3.connect(DB) as db:row=db.execute('select body from reservations where key=? and identity=?',(key,identity)).fetchone()
   if HIDDEN or not row:return self.reply(404,{'error':'receipt unavailable'})
   return self.reply(200,json.loads(row[0]))
  self.reply(404,{'error':'not found'})
 def do_POST(self):
  global FAULT,HIDDEN,POSTS
  u=urlparse(self.path)
  if u.path=='/fixture/login':
   identity=parse_qs(u.query).get('identity',[''])[0]
   if identity not in ['fixture-alice','fixture-bob']:return self.reply(400,{'error':'unknown fixture identity'})
   token=secrets.token_urlsafe(32);SESSIONS[token]=(identity,time.time()+600)
   return self.reply(200,{'identity':identity},cookie=f'transaction_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=600')
  # Fault controls are local test harness endpoints, never in workflow policy.
  if u.path=='/fixture/fault':FAULT=True;HIDDEN=True;return self.reply(200,{'armed':True})
  if u.path=='/fixture/reveal':HIDDEN=False;return self.reply(200,{'revealed':True})
  if u.path=='/fixture/expire':SESSIONS.clear();return self.reply(200,{'expired':True})
  if u.path!='/reservations':return self.reply(404,{'error':'not found'})
  identity=self.identity()
  if not identity:return self.reply(401,{'error':'sign in required'})
  try:
   size=int(self.headers.get('Content-Length','0'))
   if not 0<size<=1024:raise ValueError()
   fields=json.loads(self.rfile.read(size));key=self.headers['Idempotency-Key']
   if set(fields)!= {'sku','quantity'} or fields['sku'] not in ['P-201','F-301'] or fields['quantity'] not in ['1','2','3'] or not key or len(key)>100:raise ValueError()
  except (ValueError,KeyError,TypeError):return self.reply(400,{'error':'invalid controlled reservation'})
  with LOCK,sqlite3.connect(DB) as db:
   POSTS+=1;row=db.execute('select body from reservations where key=?',(key,)).fetchone()
   receipt={'idempotency_key':key,'identity':identity,'status':'committed','fields':fields}
   if row and json.loads(row[0])!=receipt:return self.reply(409,{'error':'idempotency conflict'})
   if not row:db.execute('insert into reservations values (?,?,?)',(key,identity,json.dumps(receipt)));db.commit()
   drop=FAULT;FAULT=False
  if drop:self.connection.shutdown(2);self.connection.close();return
  self.reply(200,receipt)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--db',required=True);p.add_argument('--port',type=int,default=7321);args=p.parse_args();DB=args.db
 with sqlite3.connect(DB) as db:db.execute('create table if not exists reservations(key text primary key,identity text,body text)')
 ThreadingHTTPServer(('127.0.0.1',args.port),Handler).serve_forever()
