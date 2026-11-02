"""Controlled internal collector export of actual redacted network observations."""
import hashlib,importlib.util,json,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
source=ROOT/'work/deps/cua-bench/tracing.py';assert hashlib.sha256(source.read_bytes()).hexdigest()=='ba3276b6840620a4048b4780312b50a15559074cbd39a23755370487b05d578b'
rows=json.loads(pathlib.Path(sys.argv[1]).read_text());assert rows
spec=importlib.util.spec_from_file_location('pinned_tracing',source);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);recorder=module.Tracing(None);recorder.start(rows[0]['run_id'])
for row in rows:recorder.record(row['kind'],row,data_images=[])
recorder.dataset.save_to_disk(sys.argv[2]);from datasets import load_from_disk
restored=load_from_disk(sys.argv[2]);assert len(restored)==len(rows)
print(json.dumps({'rows':len(rows),'synthetic':False,'originals_exported':False,'recorder_commit':'88b4b63fdf36b611bbc00c287840e821b649c193','dataset_roundtrip':True}))
