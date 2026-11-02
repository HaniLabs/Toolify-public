"""Synchronous loopback-only client for controlled integration checks.

WORKFLOW_URL must be an HTTP URL on literal 127.0.0.1 with an explicit port.
The client never uses ambient proxies or follows redirects with its bearer token.
"""
import json,os,pathlib,re,urllib.request,urllib.error
ROOT=pathlib.Path(__file__).resolve().parents[1]

class _NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,req,fp,code,msg,headers,newurl):return None

def _local_url(url=None):
 label='WORKFLOW_URL' if url is None else '--url'
 if url is None:url=os.environ.get('WORKFLOW_URL','http://127.0.0.1:7317')
 match=re.fullmatch(r'http://127\.0\.0\.1:([1-9][0-9]{0,4})/?',url)
 if not match or int(match.group(1))>65535:
  raise ValueError(f'{label} must be an HTTP URL on 127.0.0.1 with a valid explicit port')
 return url.rstrip('/')

def call(operation,/,**arguments):
 url=_local_url()
 token=os.environ.get('WORKFLOW_TOKEN') or (ROOT/'.state/owner.token').read_text().strip()
 req=urllib.request.Request(url+'/v1/call',data=json.dumps({'operation':operation,'arguments':arguments}).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
 try:
  opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),_NoRedirect())
  with opener.open(req,timeout=395 if operation in ('capture.start','task.start') else 905 if operation=='workflow.validate' else 125) as response:return json.load(response)['result']
 except urllib.error.HTTPError as error:raise RuntimeError(error.read().decode()) from error

def next_evidence_after(response, after, legacy_limit=200):
 """Resume short/empty bounded pages; retain compatibility with older servers."""
 paging=response.get('pagination')
 if paging is None:
  rows=response['events']
  if len(rows)<legacy_limit:return None
  cursor=rows[-1]['sequence']
 else:
  if not paging['has_more']:return None
  cursor=paging['next_after']
 if type(cursor) is not int or cursor<=after:raise RuntimeError('Evidence cursor did not advance')
 if any(event['sequence']>cursor for event in response['events']):raise RuntimeError('Evidence cursor precedes a returned event')
 return cursor
