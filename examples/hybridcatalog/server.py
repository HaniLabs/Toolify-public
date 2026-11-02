"""Controlled UI preparation prerequisite; isolated fixture on port 7323."""
import importlib.util, json, pathlib
from http.cookies import SimpleCookie
from http.server import ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
spec=importlib.util.spec_from_file_location('catalog',pathlib.Path(__file__).parents[1]/'catalog/server.py')
catalog=importlib.util.module_from_spec(spec);spec.loader.exec_module(catalog)
PREPARED={}
HTML=catalog.HTML.replace(b"const r=await fetch((location.pathname=='/private'?'/private/catalog':'/api/catalog')+'?q='+encodeURIComponent(q));",b"const r=await fetch('/fixture/prepare?q='+encodeURIComponent(q),{method:'POST'});")
class Handler(catalog.Handler):
 def token(self):
  c=SimpleCookie();c.load(self.headers.get('Cookie',''));v=c.get('fixture_session');return v.value if v else None
 def do_GET(self):
  u=urlparse(self.path)
  if u.path=='/hybrid':
   self.send_response(200);self.send_header('Content-Type','text/html');self.send_header('Content-Length',str(len(HTML)));self.end_headers();self.wfile.write(HTML);return
  if u.path=='/private/prepared-catalog':
   if not self.identity():self.send_error(401);return
   q=parse_qs(u.query,keep_blank_values=True).get('q',[''])[0]
   if PREPARED.get(self.token())!=q:self.send_error(409,'Select this query in the browser first');return
   self.path='/private/catalog?'+u.query
  super().do_GET()
 def do_POST(self):
  u=urlparse(self.path)
  if u.path=='/fixture/prepare':
   if not self.identity():self.send_error(401);return
   q=parse_qs(u.query,keep_blank_values=True).get('q',[''])[0]
   PREPARED[self.token()]=q
   self.path='/private/catalog?'+u.query
   super().do_GET();return
  super().do_POST()
if __name__=='__main__':ThreadingHTTPServer(('127.0.0.1',7323),Handler).serve_forever()
