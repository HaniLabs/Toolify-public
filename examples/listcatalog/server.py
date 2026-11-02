"""Controlled ordinary-text catalog UI; no JSON is displayed to the user."""
import importlib.util, pathlib
from http.server import ThreadingHTTPServer
from urllib.parse import urlparse
spec=importlib.util.spec_from_file_location('catalog',pathlib.Path(__file__).parents[1]/'catalog/server.py')
catalog=importlib.util.module_from_spec(spec);spec.loader.exec_module(catalog)
HTML=b'''<!doctype html><meta charset="utf-8"><title>List catalog</title>
<style>body{font:18px system-ui;margin:30px}input,button{font:inherit;padding:8px}p{margin:12px 0}</style>
<h1>Catalog lookup</h1><label for="query">Search products</label><input id="query"><button id="search">Search</button>
<div id="result" aria-live="polite"><p>Enter a product name.</p></div>
<p hidden>Total stock: 999999</p><p hidden>Product: Hidden item</p><p hidden>Available: 999</p>
<script>
document.querySelector('#search').onclick=async()=>{
 const q=document.querySelector('#query').value;
 const data=await (await fetch('/api/catalog?q='+encodeURIComponent(q))).json();
 const result=document.querySelector('#result');result.replaceChildren();
 for(const label of ['Query: '+data.query,'Matching products: '+data.items.length,'Total stock: '+data.total_stock]){
  const p=document.createElement('p');p.textContent=label;result.appendChild(p);
 }
 for(const item of data.items){
  for(const label of ['Product: '+item.name,'Available: '+item.stock]){const p=document.createElement('p');p.textContent=label;result.appendChild(p);}
 }
 if(q==='extra'){const p=document.createElement('p');p.textContent='Product: Unexpected';result.appendChild(p);}
 // Explicit ambiguity fault for coordinator negative validation.
 if(q==='duplicate'){const p=document.createElement('p');p.textContent='Total stock: '+data.total_stock;result.appendChild(p);}
};
</script>'''
class Handler(catalog.Handler):
 def do_GET(self):
  if urlparse(self.path).path=='/':
   self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Content-Length',str(len(HTML)));self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(HTML)
  else:super().do_GET()
 def log_message(self,*args):pass
if __name__=='__main__':ThreadingHTTPServer(('127.0.0.1',7325),Handler).serve_forever()
