"""Controlled read-only catalog fixture. No real accounts or production transactions."""
import json, secrets, time
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
SESSIONS = {}
CATALOG = [
 {"sku":"B-101","name":"Blue notebook","stock":7},
 {"sku":"B-102","name":"Black notebook","stock":4},
 {"sku":"P-201","name":"Blue pen","stock":19},
 {"sku":"P-202","name":"Red pen","stock":0},
 {"sku":"F-301","name":"Green folder","stock":12},
]
HTML = b'''<!doctype html><meta charset="utf-8"><title>Read-only catalog fixture</title>
<style>body{font:20px system-ui;margin:50px;max-width:900px}input,button{font:inherit;padding:10px}pre{padding:20px;background:#eef3f7;white-space:pre-wrap}</style>
<h1>Catalog lookup</h1><p>Controlled read-only workflow fixture</p>
<label for="query">Search products</label> <input id="query" name="query"><button id="search">Search</button>
<div><button id="login">Sign in as fixture-alice</button><button id="bob">Sign in as fixture-bob</button><button id="expire">Expire fixture session</button><span id="identity">Signed out</span></div>
<pre id="result" aria-live="polite">Enter a product name.</pre>
<script>
for(const [id,identity] of [['login','fixture-alice'],['bob','fixture-bob']]) document.querySelector('#'+id).onclick=async()=>{const r=await fetch('/fixture/login?identity='+identity,{method:'POST'});document.querySelector('#identity').textContent='Signed in as '+(await r.json()).identity};
document.querySelector('#expire').onclick=async()=>{await fetch('/fixture/expire',{method:'POST'});document.querySelector('#identity').textContent='Signed out'};
document.querySelector('#search').onclick=async()=>{
const q=document.querySelector('#query').value;
const r=await fetch((location.pathname=='/private'?'/private/catalog':'/api/catalog')+'?q='+encodeURIComponent(q));
const data=await r.json(); document.querySelector('#result').textContent=JSON.stringify(data,null,2);
};</script>'''
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  u=urlparse(self.path)
  if u.path in ['/','/private']:body=HTML;mime='text/html'
  elif u.path=='/api/whoami':
   identity=self.identity()
   if not identity:self.send_error(401);return
   body=json.dumps({'identity':identity}).encode();mime='application/json'
  elif u.path in ['/api/catalog','/private/catalog']:
   if u.path=='/private/catalog' and not self.identity():self.send_error(401);return
   q=parse_qs(u.query,keep_blank_values=True).get('q',[''])[0]
   items=[p for p in CATALOG if q.casefold() in p['name'].casefold()]
   body=json.dumps({'query':q,'items':items,'total_stock':sum(p['stock'] for p in items)},ensure_ascii=False).encode();mime='application/json'
  else:self.send_error(404);return
  self.send_response(200);self.send_header('Content-Type',mime);self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def identity(self):
  cookie=SimpleCookie();cookie.load(self.headers.get('Cookie',''));token=cookie.get('fixture_session')
  session=SESSIONS.get(token.value) if token else None
  return session[0] if session and session[1]>time.time() else None
 def do_POST(self):
  u=urlparse(self.path)
  if u.path=='/fixture/login':
   identity=parse_qs(u.query).get('identity',[''])[0]
   if identity not in ['fixture-alice','fixture-bob']:self.send_error(400);return
   token=secrets.token_urlsafe(32);SESSIONS[token]=(identity,time.time()+600)
   body=json.dumps({'identity':identity}).encode();self.send_response(200);self.send_header('Set-Cookie',f'fixture_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=600');self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
  elif u.path=='/fixture/expire':
   cookie=SimpleCookie();cookie.load(self.headers.get('Cookie',''));token=cookie.get('fixture_session')
   # Controlled server-side expiry: revoke all fixture sessions, including
   # saved Go handoffs whose browser process has already ended.
   SESSIONS.clear()
   self.send_response(204);self.end_headers()
  else:self.send_error(404)
if __name__=='__main__':ThreadingHTTPServer(('127.0.0.1',7320),Handler).serve_forever()
