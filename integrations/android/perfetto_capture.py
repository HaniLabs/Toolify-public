#!/usr/bin/env python3
"""One bounded ATrace window on a Cua-owned emulator, with local SQL analysis.
The raw trace is device-wide; the decoded report is restricted to the configured
app's process/thread tracks. No UI interaction or arbitrary command API exists.
"""
import base64,csv,hashlib,io,json,os,re,select,signal,subprocess,sys,tempfile,time,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from integrations.android.local import WORK
from integrations.android.log_stream import start_ticks
from scripts.setup_perfetto import SHA256 as PROCESSOR_SHA256
PACKAGE=re.compile(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+')
MAX_TRACE=12<<20
CHUNK=2<<20
MAX_ROWS=2000
PROCESSOR=ROOT/'work/perfetto/trace_processor_shell'

def config(package,seconds):
 if not PACKAGE.fullmatch(package) or len(package)>200 or type(seconds)!=int or not 10<=seconds<=120:raise ValueError('Invalid Perfetto scope/budget')
 return f'''buffers {{ size_kb: 8192 fill_policy: RING_BUFFER }}
duration_ms: {seconds*1000}
incremental_state_config {{ clear_period_ms: 5000 }}
data_sources {{ config {{ name: "linux.ftrace" ftrace_config {{
 atrace_categories: "view"
 atrace_categories: "am"
 atrace_apps: "{package}"
}} }} }}
data_sources {{ config {{ name: "linux.process_stats" process_stats_config {{
 scan_all_processes_on_start: true
 record_thread_names: true
 proc_stats_poll_ms: 1000
}} }} }}
'''

def query(trace,sql):
 # Fixed SQL only; stdin is never an agent-provided query. File outputs bound
 # memory before parsing; timeout bounds trace processor work.
 with tempfile.TemporaryFile() as output:
  result=subprocess.run([str(PROCESSOR),'query',str(trace),sql],stdout=output,stderr=subprocess.DEVNULL,timeout=15)
  if result.returncode!=0:raise RuntimeError('Perfetto analysis failed')
  output.seek(0,2)
  if output.tell()>2<<20:raise RuntimeError('Perfetto query exceeded output budget')
  output.seek(0);rows=list(csv.DictReader(io.StringIO(output.read().decode())))
  return [{k:None if v=='[NULL]' else v for k,v in row.items()} for row in rows]

def analyze(trace,package):
 if not PACKAGE.fullmatch(package):raise ValueError('Invalid package')
 processes=query(trace,f"select upid,pid,name,cmdline,start_ts,end_ts from process where cmdline='{package}' order by upid limit 65")
 if len(processes)>64:raise RuntimeError('Too many app process epochs')
 # cmdline exact match excludes similarly named apps and package helper processes.
 slices=query(trace,f"select s.id,s.ts,s.dur,s.name,t.tid,p.pid,p.upid from slice s join thread_track tr on tr.id=s.track_id join thread t on t.utid=tr.utid join process p on p.upid=t.upid where p.cmdline='{package}' order by s.ts,s.id limit {MAX_ROWS+1}")
 counts=query(trace,f"select count(*) as n from slice s join thread_track tr on tr.id=s.track_id join thread t on t.utid=tr.utid join process p on p.upid=t.upid where p.cmdline='{package}'")
 stats=query(trace,"select name,idx,severity,source,value from stats where value>0 and (severity!='info' or name like '%discard%' or name like '%overrun%' or name like '%overwrit%') order by name,idx limit 257")
 if len(stats)>256:raise RuntimeError('Too many loss diagnostics')
 bounds=query(trace,'select start_ts,end_ts from trace_bounds')
 clocks=query(trace,"select ts,clock_id,clock_name,clock_value,snapshot_id from clock_snapshot where clock_name in ('BOOTTIME','REALTIME') order by snapshot_id,clock_id limit 64")
 total=int(counts[0]['n']);slices=slices[:MAX_ROWS]
 for row in processes:
  row['pid']=int(row['pid']);row['upid']=int(row['upid'])
 for row in slices:
  for key in ['pid','tid','upid']:row[key]=int(row[key])
 for row in stats:row['value']=int(row['value'])
 return {'package':package,'processes':processes,'slices':slices,'total_app_slices':total,'omitted_app_slices':max(0,total-len(slices)),'diagnostics':stats,'trace_bounds':bounds,'clock_snapshots':clocks,'clock_basis':'Trace Processor source trace time; clock snapshots retained; no host-wall normalization or action causality claimed'}

def emit(row):
 print(json.dumps(row,separators=(',',':')),flush=True)

def main():
 os.umask(0o077);parent=os.getppid();stopping=False;remote=None;device_pid=None;device_start=None;binding=None;adb=None
 def stop(*_):
  nonlocal stopping
  stopping=True
 signal.signal(signal.SIGTERM,stop)
 signal.signal(signal.SIGINT,stop)
 request=json.loads(sys.stdin.buffer.readline(16384))
 binding=request['binding'];package=request['package'];seconds=request['seconds'];configuration=config(package,seconds)
 if binding.get('serial')!='emulator-5554' or not re.fullmatch(r'[a-f0-9-]{36}',binding.get('boot_id','')):raise ValueError('Unsupported device binding')
 owner=int(binding['emulator_pid'])
 command=subprocess.check_output(['/bin/ps','-ww','-p',str(owner),'-o','command='],text=True,timeout=5)
 if str(WORK/'sdk/emulator') not in command:raise RuntimeError('Emulator owner unavailable')
 if not PROCESSOR.is_file() or hashlib.sha256(PROCESSOR.read_bytes()).hexdigest()!=PROCESSOR_SHA256:raise RuntimeError('Pinned processor unavailable; run scripts/setup_perfetto.py')
 env=dict(os.environ,ADB_SERVER_SOCKET='tcp:5039',ANDROID_ADB_SERVER_PORT='5039')
 adb=[str(WORK/'sdk/platform-tools/adb'),'-s',binding['serial']]
 def shell(command,check=True,timeout=5,**kwargs):
  return subprocess.run(adb+['shell',command],capture_output=True,check=check,env=env,timeout=timeout,**kwargs)
 def verify_boot():
  if shell('cat /proc/sys/kernel/random/boot_id').stdout.decode().strip()!=binding['boot_id']:raise RuntimeError('Device boot changed')
 def device_identity():
  result=shell('cat /proc/'+str(device_pid)+'/stat',check=False)
  if result.returncode!=0:return None
  ticks=start_ticks(result.stdout.decode())
  cmd=shell('cat /proc/'+str(device_pid)+'/cmdline',check=False).stdout.decode().replace('\x00',' ')
  if remote not in cmd or 'perfetto' not in cmd:return None
  return ticks
 def finish_device():
  verify_boot()
  if device_identity()==device_start:
   shell('kill -INT '+str(device_pid))
  deadline=time.monotonic()+10
  while device_identity()==device_start:
   if time.monotonic()>deadline:raise RuntimeError('Owned Perfetto recorder did not stop')
   time.sleep(.1)
 try:
  verify_boot();version=shell('perfetto --version').stdout.decode().strip()
  remote='/data/misc/perfetto-traces/workflow-'+uuid.uuid4().hex+'.pftrace'
  begun=time.monotonic();started=time.time()
  result=shell('perfetto --background-wait --txt -c - -o '+remote,input=configuration.encode(),timeout=35)
  pid_text=result.stdout.decode().strip()
  if not re.fullmatch(r'[1-9][0-9]*',pid_text):raise RuntimeError('Perfetto recorder identity unavailable')
  device_pid=int(pid_text);device_start=device_identity()
  if device_start is None:raise RuntimeError('Perfetto recorder exited before admission')
  emit({'kind':'ready','version':version,'seconds':seconds})
  while not stopping and time.monotonic()-begun<seconds:
   if os.getppid()!=parent:stopping=True;break
   ready,_,_=select.select([sys.stdin],[],[],.2)
   if ready:sys.stdin.buffer.read(1);stopping=True;break
  finish_device();stopped=time.time()
  with tempfile.TemporaryDirectory(prefix='perfetto-',dir=str(ROOT/'work/perfetto')) as directory:
   path=Path(directory)/'capture.pftrace'
   size=int(shell('stat -c %s '+remote).stdout)
   if size<=0 or size>MAX_TRACE:raise RuntimeError('Perfetto trace outside storage budget')
   with path.open('wb') as output:
    subprocess.run(adb+['exec-out','cat',remote],stdout=output,stderr=subprocess.DEVNULL,check=True,env=env,timeout=15)
   if path.stat().st_size!=size:raise RuntimeError('Incomplete Perfetto transfer')
   raw=path.read_bytes();digest=hashlib.sha256(raw).hexdigest()
   report=analyze(path,package);report.update(boot_id=binding['boot_id'],serial=binding['serial'],version=version,processor_sha256=PROCESSOR_SHA256,trace_sha256=digest,trace_bytes=size,host_start=started,host_stop=stopped,ended_by='stop_requested' if stopping else 'duration_limit',configuration=configuration)
   for index,start in enumerate(range(0,size,CHUNK)):
    emit({'kind':'chunk','index':index,'total':(size+CHUNK-1)//CHUNK,'trace_sha256':digest,'data':base64.b64encode(raw[start:start+CHUNK]).decode()})
   emit({'kind':'report','report':report})
  shell('rm -f '+remote);remote=None
  emit({'kind':'complete'})
 finally:
  if remote is not None:
   if device_pid is not None and device_start is not None:finish_device()
   verify_boot();shell('rm -f '+remote)
if __name__=='__main__':
 try:main()
 except Exception:
  emit({'kind':'error','message':'Perfetto capture, scope, cleanup or analysis failed'})
  raise
