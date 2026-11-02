"""Controlled HTTP prerequisite fixture; identifiers grant no account authority."""
import http.server,json,secrets,threading,urllib.parse
from verify_http_capture import SECRET
class Origin:
 def __init__(self):
  self.requests=[];self.selections={};self.lock=threading.Lock();parent=self
  class Handler(http.server.BaseHTTPRequestHandler):
   def log_message(self,*args):pass
   def do_GET(self):
    u=urllib.parse.urlsplit(self.path);query=urllib.parse.parse_qs(u.query);status=200
    with parent.lock:
     parent.requests.append((self.command,self.path))
     if u.path=='/api/select':
      identifier='selection-'+secrets.token_hex(12);parent.selections[identifier]=query.get('q',[''])[0];value={'selection_id':identifier}
     elif u.path=='/api/result':
      identifier=query.get('selection_id',[''])[0]
      if identifier not in parent.selections:status=410;value={'error':'selection expired'}
      else:
       q=parent.selections[identifier];items=[{'name':n,'stock':v} for n,v in [('Green tea',8),('Black tea',3),('Coffee beans',5),('Ceramic mug',2)] if q.lower() in n.lower()];value={'query':q,'items':items,'total_stock':sum(i['stock'] for i in items)}
     else:status=404;value={'error':'unknown operation'}
    raw=json.dumps(value).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Set-Cookie','fixture='+SECRET+'; HttpOnly');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
  self.server=http.server.ThreadingHTTPServer(('127.0.0.1',7345),Handler);self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
 def expire(self):
  with self.lock:self.selections.clear()
 def close(self):self.server.shutdown();self.server.server_close();self.thread.join()
