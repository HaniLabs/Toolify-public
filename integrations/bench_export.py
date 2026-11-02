#!/usr/bin/env python3
"""Export authorized, redacted completed evidence through ONE upstream recorder.
No synthetic events, live-viewer patch, Cua checkout, or raw-session export.
"""
import sys
import argparse, base64, hashlib, importlib.util, json, pathlib, tempfile, urllib.request
from io import BytesIO
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from client import _local_url, _NoRedirect, next_evidence_after
from prepare_release import publish_directory
PIN = '88b4b63fdf36b611bbc00c287840e821b649c193'
SHA256 = 'ba3276b6840620a4048b4780312b50a15559074cbd39a23755370487b05d578b'
def load_recorder(bootstrap_dir):
 source=bootstrap_dir/'deps/cua-bench/tracing.py'
 try: contents=source.read_bytes()
 except FileNotFoundError:raise RuntimeError(f'Pinned recorder not found in {bootstrap_dir}; select the bootstrap directory with --bootstrap-dir') from None
 if hashlib.sha256(contents).hexdigest()!=SHA256:raise RuntimeError('Pinned recorder integrity mismatch')
 # Execute exactly the verified bytes: Python's loader may otherwise use a
 # stale bytecode cache or reread a file changed after the digest check.
 spec=importlib.util.spec_from_file_location('pinned_cua_bench_tracing',source);module=importlib.util.module_from_spec(spec)
 exec(compile(contents,str(source),'exec'),module.__dict__)
 return module
def image_fingerprint(image):
 rgba=image.convert('RGBA')
 return (rgba.size[0],rgba.size[1],hashlib.sha256(rgba.tobytes()).hexdigest())

def validate_output(output):
 if output.exists() or output.is_symlink():raise RuntimeError('Refusing to overwrite trace')
 if output.parent.is_symlink() or not output.parent.is_dir():raise RuntimeError('Trace output parent must be an existing directory, not a symlink')

def save_verified_trace(dataset, output, count, image_count, row_image_pixel_hashes):
 # Save and verify in a private sibling directory before exclusive publication.
 # Dataset.save_to_disk otherwise follows symlinks and writes into existing paths.
 validate_output(output)
 if len(dataset)!=count:raise RuntimeError('Bench trace row count mismatch')
 columns=['event_name','data_json','trajectory_id','timestamp']
 original_metadata=dataset.select_columns(columns)
 with tempfile.TemporaryDirectory(prefix='.bench-export-',dir=output.parent) as temporary:
  staged=pathlib.Path(temporary)/'trace'
  dataset.save_to_disk(str(staged))
  # Keep exported metadata and optional screenshots private after publication.
  staged.chmod(0o700)
  from datasets import load_from_disk
  restored=load_from_disk(str(staged))
  if len(restored)!=count:raise RuntimeError('Bench trace row count mismatch')
  for original,loaded in zip(original_metadata,restored.select_columns(columns),strict=True):
   if original!=loaded:raise RuntimeError('Bench trace metadata mismatch')
  if sum(len(row['data_images']) for row in restored)!=image_count:raise RuntimeError('Bench trace image count mismatch')
  if [[image_fingerprint(image) for image in row['data_images']] for row in restored]!=row_image_pixel_hashes:raise RuntimeError('Bench trace image pixels or event association mismatch')
  publish_directory(staged,output)

def main():
 p=argparse.ArgumentParser();p.add_argument('--include-images',action='store_true',help='Explicitly export unredacted screenshot pixels; requires artifact permission');p.add_argument('--run',required=True);p.add_argument('--account',required=True);p.add_argument('--output',type=pathlib.Path,required=True);p.add_argument('--url',default='http://127.0.0.1:7317');p.add_argument('--token-file',type=pathlib.Path,default=ROOT/'.state/owner.token');p.add_argument('--bootstrap-dir',type=pathlib.Path,default=ROOT/'work',help='Bootstrap output directory containing the pinned Bench recorder (default: work/)');args=p.parse_args()
 endpoint=_local_url(args.url)
 validate_output(args.output)
 opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),_NoRedirect())
 from PIL import Image
 module=load_recorder(args.bootstrap_dir)
 recorder=module.Tracing(None);recorder.start(args.run);after=0;coverage=False;count=0;image_count=0;row_image_pixel_hashes=[]
 while True:
  payload={'operation':'evidence.search','arguments':{'account_id':args.account,'run_id':args.run,'after':after,'limit':200}}
  req=urllib.request.Request(endpoint+'/v1/call',data=json.dumps(payload).encode(),headers={'Authorization':'Bearer '+args.token_file.read_text().strip(),'Content-Type':'application/json'})
  with opener.open(req,timeout=30) as r:response=json.load(r)['result']
  events=response['events']
  next_after=next_evidence_after(response,after)
  for event in events:
   coverage=coverage or event['kind']=='capture.coverage';images=[];event_image_pixel_hashes=[]
   if args.include_images and event['kind']=='ui.screenshot':
    payload={'operation':'evidence.artifact','arguments':{'account_id':args.account,'event_ref':event['run_id']+'/'+event['id']}}
    req=urllib.request.Request(endpoint+'/v1/call',data=json.dumps(payload).encode(),headers={'Authorization':'Bearer '+args.token_file.read_text().strip(),'Content-Type':'application/json'})
    with opener.open(req,timeout=30) as response:artifact=json.load(response)['result']
    pixels=base64.b64decode(artifact['data'],validate=True)
    if hashlib.sha256(pixels).hexdigest()!=event['data']['sha256']:raise RuntimeError('Screenshot hash mismatch')
    images.append(pixels);image_count+=1
    event_image_pixel_hashes.append(image_fingerprint(Image.open(BytesIO(pixels))))
   recorder.record(event['kind'],event,data_images=images);row_image_pixel_hashes.append(event_image_pixel_hashes);count+=1
  if next_after is None:break
  after=next_after
 if not coverage:raise RuntimeError('Completed capture.coverage event required; stop capture first')
 save_verified_trace(recorder.dataset,args.output,count,image_count,row_image_pixel_hashes)
 print(json.dumps({'rows':count,'images':image_count,'image_pixels_roundtrip_verified':True,'unredacted_image_export':args.include_images,'run_id':args.run,'recorder_commit':PIN,'recorder_sha256':SHA256,'synthetic':False,'content':('redacted event metadata with explicitly requested unredacted screenshots' if args.include_images else 'redacted captured event metadata'),'dataset':str(args.output)},indent=2))
if __name__=='__main__':main()
