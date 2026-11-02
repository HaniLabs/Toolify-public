"""Fixed read-only session-bus collector, invoked by Cua argv/stdio exec."""
import json,os,queue,re,signal,subprocess,sys,threading,time
from pathlib import Path
from gi.repository import Gio,GLib

LIMIT=65536
stop=threading.Event();ready=threading.Event();messages=queue.Queue(256);missing={};failure=False
meta=None;monitor=None;binding=None;names=[];bus_id='';meta_name='';reader=None
stats_lock=threading.Lock()
def emit(row):print(json.dumps(row,separators=(',',':')),flush=True)
def miss(reason):
 with stats_lock:missing[reason]=missing.get(reason,0)+1
def identity():
 boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
 stat=Path('/proc/%d/stat'%binding['process_id']).read_text();tail=stat.rsplit(') ',1)[1].split()
 return boot,tail[19]
def bound():return identity()==(binding['boot_id'],binding['process_start'])
def call(method,args=None,result=None):
 return meta.call_sync('org.freedesktop.DBus','/org/freedesktop/DBus','org.freedesktop.DBus',method,args,GLib.VariantType.new(result) if result else None,Gio.DBusCallFlags.NO_AUTO_START,3000,None).unpack()
def receive():
 while True:
  raw=monitor.stdout.readline(LIMIT+1)
  if not raw:break
  if len(raw)>LIMIT:
   miss('oversized_message')
   while raw and not raw.endswith(b'\n'):raw=monitor.stdout.readline(LIMIT+1)
   continue
  try:
   obj=json.loads(raw);sender=obj.get('sender','');dest=obj.get('destination','')
   # Monitor readiness is confirmed by a reply to our own read-only GetId,
   # not by a delay or the mere existence of the busctl process.
   if sender=='org.freedesktop.DBus' and dest==meta_name and obj.get('type')=='method_return' and obj.get('payload',{}).get('data')==[bus_id]:ready.set()
   if sender not in names and dest not in names:continue
   row={'kind':'message','bus_id':bus_id,'epoch':obj['timestamp-realtime']/1000000,'pid':binding['process_id'],'start_ticks':binding['process_start'],'type':obj['type'],'sender':sender,'destination':dest,'serial':obj['cookie'],'reply_serial':obj.get('reply_cookie',0),'raw':raw.decode('utf-8')}
   messages.put_nowait(row)
  except queue.Full:miss('guest_queue_full')
  except Exception:miss('message_decode_failed')
try:
 first=sys.stdin.readline(16385)
 if len(first)>16384:raise RuntimeError('binding too large')
 binding=json.loads(first)
 if set(binding)!={'process_id','boot_id','process_start'} or type(binding['process_id']) is not int or binding['process_id']<=1 or not re.fullmatch('[a-f0-9-]{36}',binding['boot_id']) or not re.fullmatch('[0-9]+',binding['process_start']):raise RuntimeError('invalid binding')
 if not bound():raise RuntimeError('process binding changed')
 address=os.environ.get('DBUS_SESSION_BUS_ADDRESS','')
 if not address.startswith('unix:path=') or ';' in address:raise RuntimeError('local session bus required')
 flags=Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT|Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
 meta=Gio.DBusConnection.new_for_address_sync(address,flags,None,None);meta.set_exit_on_close(False);meta_name=meta.get_unique_name()
 bus_id=call('GetId',result='(s)')[0]
 for name in call('ListNames',result='(as)')[0]:
  if not re.fullmatch(r':[0-9]+\.[0-9]+',name):continue
  try:pid=call('GetConnectionUnixProcessID',GLib.Variant('(s)',(name,)),'(u)')[0]
  except GLib.Error:continue
  if pid==binding['process_id']:names.append(name)
 if not names or len(names)>16:raise RuntimeError('bound process needs 1..16 existing session-bus connections')
 rules=[rule for n in names for rule in ["sender='%s'"%n,"destination='%s'"%n]]+["destination='%s'"%meta_name]
 monitor=subprocess.Popen(['busctl','--address='+address,'--json=short']+['--match='+r for r in rules]+['monitor'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
 reader=threading.Thread(target=receive,daemon=True);reader.start()
 deadline=time.monotonic()+8
 while not ready.wait(.1):
  if monitor.poll() is not None or time.monotonic()>deadline:raise RuntimeError('monitor readiness unavailable')
  if call('GetId',result='(s)')[0]!=bus_id:raise RuntimeError('bus changed')
 if not bound():raise RuntimeError('process changed during attach')
 emit({'kind':'ready','bus_id':bus_id,'names':names,'pid':binding['process_id'],'start_ticks':binding['process_start'],'helper_pid':os.getpid(),'monitor_pid':monitor.pid,'monitor_version':subprocess.check_output(['busctl','--version'],text=True,timeout=3).splitlines()[0]})
 def stdin_closed():
  for _ in sys.stdin:pass
  stop.set()
 threading.Thread(target=stdin_closed,daemon=True).start()
 for sig in [signal.SIGTERM,signal.SIGINT,signal.SIGHUP]:signal.signal(sig,lambda *_:stop.set())
 deadline=time.monotonic()+1800;checked=0;count=0;total=0
 while not stop.is_set():
  if time.monotonic()>=deadline:miss('duration_limit');break
  if time.monotonic()-checked>=1:
   if monitor.poll() is not None or meta.is_closed() or not bound():raise RuntimeError('bound process or bus disconnected')
   checked=time.monotonic()
  try:row=messages.get(timeout=.05)
  except queue.Empty:continue
  count+=1;total+=len(row['raw'].encode())
  if count>4096 or total>8*1024*1024:miss('capture_budget');break
  emit(row)
except Exception:
 failure=True;miss('monitor_failed')
finally:
 if monitor:
  if monitor.poll() is None:monitor.terminate()
  try:monitor.wait(timeout=3)
  except subprocess.TimeoutExpired:monitor.kill();monitor.wait();failure=True;miss('monitor_forced_stop')
 if reader:reader.join(timeout=2)
 if meta:
  try:meta.close_sync(None)
  except GLib.Error:pass
 if not messages.empty():missing['stop_queue_omitted']=messages.qsize()
 try:emit({'kind':'coverage','missing':missing,'failed':failure})
 except BrokenPipeError:pass
sys.exit(1 if failure else 0)
