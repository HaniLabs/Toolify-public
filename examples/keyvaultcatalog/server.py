"""Controlled loopback password fixture; never a production authentication service.
A private config supplies a random test credential. /provision exists only while
its sibling provision.enabled file exists, for seeding an isolated browser.
"""
import argparse, html, importlib.util, json, pathlib, secrets, threading, time
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit, parse_qs
ROOT=pathlib.Path(__file__).resolve().parents[2]
module_spec=importlib.util.spec_from_file_location('catalog',ROOT/'examples/catalog/server.py')
catalog=importlib.util.module_from_spec(module_spec);module_spec.loader.exec_module(catalog)

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--config',type=pathlib.Path,required=True);args=parser.parse_args()
 config=json.loads(args.config.read_text());sessions={};counts={'attempted':0,'successful':0};lock=threading.Lock()
 class Handler(BaseHTTPRequestHandler):
  def log_message(self,*args):pass
  def identity(self):
   cookie=SimpleCookie();cookie.load(self.headers.get('Cookie',''));value=cookie.get('fixture_session')
   with lock:session=sessions.get(value.value) if value else None
   return session[0] if session and session[1]>time.time() else None
  def send(self,body,status=200,mime='text/html'):
   if isinstance(body,str):body=body.encode()
   self.send_response(status);self.send_header('Content-Type',mime);self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
  def do_GET(self):
   u=urlsplit(self.path)
   if u.path in ('/login','/provision'):
    seed=u.path=='/provision'
    if seed and not (args.config.parent/'provision.enabled').exists():self.send_error(404);return
    username=html.escape(config['username'],quote=True) if seed else '';password=html.escape(config['password'],quote=True) if seed else ''
    self.send(f'''<!doctype html><meta charset="utf-8"><title>Workflow Keyvault Test Login</title><h1>Workflow Keyvault Test Login</h1><p>Dedicated local test account</p><form method="POST" action="/login"><label for="username">Username</label><input id="username" name="username" autocomplete="username" value="{username}"><label for="password">Password</label><input id="password" type="password" name="password" autocomplete="current-password" value="{password}"><button type="submit">Sign in</button></form>''')
   elif u.path=='/api/whoami':
    identity=self.identity()
    if not identity:self.send_error(401);return
    self.send(json.dumps({'identity':identity}),mime='application/json')
   elif u.path=='/private':
    if not self.identity():self.send_response(303);self.send_header('Location','/login');self.end_headers();return
    self.send('''<!doctype html><meta charset="utf-8"><title>Workflow Keyvault Catalog</title><h1>Authenticated catalog</h1><p>Signed in as fixture-alice</p><label for="query">Search products</label><input id="query"><button id="search">Search</button><pre id="result">Enter a query.</pre><script>document.querySelector('#search').onclick=async()=>{const r=await fetch('/private/catalog?q='+encodeURIComponent(document.querySelector('#query').value));document.querySelector('#result').textContent=JSON.stringify(await r.json());};</script>''')
   elif u.path=='/private/catalog':
    if not self.identity():self.send_error(401);return
    q=parse_qs(u.query,keep_blank_values=True).get('q',[''])[0];items=[p for p in catalog.CATALOG if q.casefold() in p['name'].casefold()]
    self.send(json.dumps({'query':q,'items':items,'total_stock':sum(p['stock'] for p in items)}),mime='application/json')
   elif u.path=='/fixture/status':
    with lock:result=dict(counts)
    self.send(json.dumps(result),mime='application/json')
   else:self.send_error(404)
  def do_POST(self):
   if urlsplit(self.path).path=='/fixture/expire':
    with lock:sessions.clear()
    self.send('',204);return
   if urlsplit(self.path).path!='/login':self.send_error(404);return
   n=int(self.headers.get('Content-Length','0'))
   if n<0 or n>4096:self.send_error(413);return
   fields=parse_qs(self.rfile.read(n).decode(),keep_blank_values=True)
   ok=secrets.compare_digest(fields.get('username',[''])[0],config['username']) and secrets.compare_digest(fields.get('password',[''])[0],config['password'])
   with lock:
    counts['attempted']+=1
    if ok:counts['successful']+=1
   if not ok:self.send('Incorrect test credentials',401);return
   token=secrets.token_urlsafe(32)
   with lock:sessions[token]=('fixture-alice',time.time()+600)
   self.send_response(303);self.send_header('Location','/private');self.send_header('Set-Cookie',f'fixture_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=600');self.send_header('Content-Length','0');self.end_headers()
 server=ThreadingHTTPServer(('127.0.0.1',config['port']),Handler);server.serve_forever()
if __name__=='__main__':main()
