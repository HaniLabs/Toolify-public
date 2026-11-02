"""Loopback-only test origin and strict forwarding HTTP proxy. No TLS MITM."""
import http.client,http.server,json,threading,urllib.parse

class Fixture:
 def __init__(self):
  self.records=[];self.lock=threading.Lock();self.available=True
  parent=self
  class Origin(http.server.BaseHTTPRequestHandler):
   def log_message(self,*args):pass
   def do_GET(self):
    u=urllib.parse.urlsplit(self.path)
    if u.path!='/catalog':self.send_error(404);return
    q=urllib.parse.parse_qs(u.query).get('q',[''])[0]
    items=[{'name':name,'stock':stock} for name,stock in [('Green tea',8),('Black tea',3),('Coffee beans',5),('Ceramic mug',2)] if q.lower() in name.lower()]
    raw=json.dumps({'query':q,'items':items,'total_stock':sum(i['stock'] for i in items)}).encode()
    with parent.lock:parent.records.append({'source':'origin','query':q,'via_proxy':self.headers.get('X-Workflow-Fixture-Proxy')=='yes'})
    self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
  class Proxy(http.server.BaseHTTPRequestHandler):
   def log_message(self,*args):pass
   def do_GET(self):
    u=urllib.parse.urlsplit(self.path)
    if u.scheme!='http' or u.netloc!='10.0.2.2:7345' or u.path!='/catalog':self.send_error(403);return
    q=urllib.parse.parse_qs(u.query).get('q',[''])[0]
    with parent.lock:parent.records.append({'source':'proxy','query':q,'available':parent.available})
    if not parent.available:self.send_error(503);return
    c=http.client.HTTPConnection('127.0.0.1',7345,timeout=5)
    try:
     c.request('GET',u.path+('?' +u.query if u.query else ''),headers={'X-Workflow-Fixture-Proxy':'yes'});r=c.getresponse();raw=r.read(65537)
     if len(raw)>65536:raise ValueError('Fixture response bound')
     self.send_response(r.status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
    finally:c.close()
  self.origin=http.server.ThreadingHTTPServer(('127.0.0.1',7345),Origin)
  try:self.proxy=http.server.ThreadingHTTPServer(('127.0.0.1',0),Proxy)
  except BaseException:self.origin.server_close();raise
  self.threads=[threading.Thread(target=s.serve_forever,daemon=True) for s in [self.origin,self.proxy]]
  for t in self.threads:t.start()
  self.config={'kind':'http','address':'10.0.2.2:'+str(self.proxy.server_port)}
 def close(self):
  for s in [self.proxy,self.origin]:s.shutdown();s.server_close()
  for t in self.threads:t.join(timeout=5)
 def snapshot(self):
  with self.lock:return list(self.records)
