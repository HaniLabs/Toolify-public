"""Read-only lookup fixture. A fresh, short-lived selection ID is a prerequisite.
IDs identify public catalog selections, grant no account/credential authority,
and cannot be replaced with a baked-in ID from the discovery recording.
"""
import json,secrets,time,threading
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlparse,parse_qs
SELECTIONS={};LOCK=threading.Lock();LOOKUPS=0;RESOLVES=0
CATALOG=[{'sku':'B-101','name':'Blue notebook','stock':7},{'sku':'P-201','name':'Blue pen','stock':19},{'sku':'F-301','name':'Green folder','stock':12}]
HTML=b'''<!doctype html><meta charset="utf-8"><title>Fresh lookup fixture</title><style>body{font:20px system-ui;margin:45px}input,button{font:inherit;padding:10px}pre{background:#eef3f7;padding:20px;white-space:pre-wrap}</style><h1>Fresh catalog lookup</h1><p>Read-only controlled fixture. Each lookup obtains a fresh selection identifier.</p><label for="query">Search products</label><input id="query"><button id="search">Search</button><pre id="result" aria-live="polite">No result.</pre><script>
document.getElementById('search').onclick=async()=>{const q=document.getElementById('query').value;const start=await (await fetch('/api/select?q='+encodeURIComponent(q))).json();const result=await (await fetch('/api/result?selection_id='+encodeURIComponent(start.selection_id))).json();document.getElementById('result').textContent=JSON.stringify(result,null,2)};
</script>'''
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def reply(self,status,value,mime='application/json'):
  body=value if isinstance(value,bytes) else json.dumps(value).encode();self.send_response(status);self.send_header('Content-Type',mime);self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def do_GET(self):
  global LOOKUPS,RESOLVES
  u=urlparse(self.path);q=parse_qs(u.query,keep_blank_values=True)
  if u.path=='/':return self.reply(200,HTML,'text/html')
  if u.path=='/fixture/stats':return self.reply(200,{'lookups':LOOKUPS,'resolves':RESOLVES})
  if u.path=='/api/select':
   query=q.get('q',[''])[0]
   if len(query)>100:return self.reply(400,{'error':'query too long'})
   with LOCK:
    now=time.monotonic()
    for k in list(SELECTIONS):
     if SELECTIONS[k][1]<now:del SELECTIONS[k]
    key='selection-'+secrets.token_hex(12);SELECTIONS[key]=(query,now+20);LOOKUPS+=1
   return self.reply(200,{'selection_id':key,'expires_in_seconds':20})
  if u.path=='/api/result':
   with LOCK:selection=SELECTIONS.get(q.get('selection_id',[''])[0]);RESOLVES+=1
   if not selection or selection[1]<time.monotonic():return self.reply(410,{'error':'selection expired; obtain a fresh selection'})
   query=selection[0];items=[x for x in CATALOG if query.casefold() in x['name'].casefold()]
   return self.reply(200,{'query':query,'items':items,'total_stock':sum(x['stock'] for x in items)})
  self.reply(404,{'error':'not found'})
 def do_POST(self):
  if self.path=='/fixture/expire':
   with LOCK:SELECTIONS.clear()
   return self.reply(200,{'expired':True})
  self.reply(405,{'error':'read-only fixture'})
if __name__=='__main__':ThreadingHTTPServer(('127.0.0.1',7322),Handler).serve_forever()
