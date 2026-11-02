"""Fixed single-method D-Bus transport. Configuration comes from trusted host code."""
import json,os,re,sys,time
from pathlib import Path
from gi.repository import Gio,GLib

def emit(v):print(json.dumps(v,separators=(',',':')),flush=True)
def line(limit):
 raw=sys.stdin.readline(limit+1)
 if len(raw)>limit:raise RuntimeError('frame budget')
 return json.loads(raw) if raw else None
bus=None;failed=False
try:
 config=line(16384)
 if not config or set(config)!={'binding','method'}:raise RuntimeError('configuration required')
 binding=config['binding'];method=config['method']
 if set(binding)!={'process_id','process_start','boot_id'} or type(binding['process_id']) is not int or binding['process_id']<=1:raise RuntimeError('invalid binding')
 def bound():
  return Path('/proc/sys/kernel/random/boot_id').read_text().strip()==binding['boot_id'] and Path('/proc/%d/stat'%binding['process_id']).read_text().rsplit(') ',1)[1].split()[19]==binding['process_start']
 if not bound():raise RuntimeError('process epoch changed')
 address=os.environ.get('DBUS_SESSION_BUS_ADDRESS','')
 if not address.startswith('unix:path=') or ';' in address:raise RuntimeError('local session bus required')
 bus=Gio.DBusConnection.new_for_address_sync(address,Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT|Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,None,None);bus.set_exit_on_close(False)
 def meta(name,args,result):return bus.call_sync('org.freedesktop.DBus','/org/freedesktop/DBus','org.freedesktop.DBus',name,args,GLib.VariantType.new(result),Gio.DBusCallFlags.NO_AUTO_START,3000,None).unpack()[0]
 bus_id=meta('GetId',None,'(s)')
 owner=meta('GetNameOwner',GLib.Variant('(s)',(method['bus_name'],)),'(s)')
 if not re.fullmatch(r':[0-9]+\.[0-9]+',owner):raise RuntimeError('unique owner required')
 def attested():
  return bound() and not bus.is_closed() and meta('GetNameOwner',GLib.Variant('(s)',(method['bus_name'],)),'(s)')==owner and meta('GetConnectionUnixProcessID',GLib.Variant('(s)',(owner,)),'(u)')==binding['process_id']
 if not attested():raise RuntimeError('bus owner does not match app')
 emit({'kind':'ready','bus_id':bus_id,'owner':owner,'pid':binding['process_id'],'start_ticks':binding['process_start'],'helper_pid':os.getpid()})
 deadline=time.monotonic()+1800;count=0
 while True:
  request=line(32768)
  if request is None:break
  count+=1
  if time.monotonic()>deadline or count>method['max_calls']:raise RuntimeError('call budget')
  if set(request)!={'id','value'} or type(request['id']) is not int or request['id']!=count or not isinstance(request['value'],str) or '\0' in request['value'] or len(request['value'].encode())>method['max_input_bytes']:raise RuntimeError('invalid arguments')
  if not attested():raise RuntimeError('bus owner or process changed')
  response=bus.call_sync(owner,method['object_path'],method['interface'],method['member'],GLib.Variant('(s)',(request['value'],)),GLib.VariantType.new('(s)'),Gio.DBusCallFlags.NO_AUTO_START,3000,None).unpack()[0]
  if len(response.encode())>method['max_output_bytes']:raise RuntimeError('reply budget')
  value=json.loads(response)
  if not isinstance(value,(dict,list)):raise RuntimeError('object or array JSON reply required')
  if not attested():raise RuntimeError('process or owner changed during call')
  emit({'kind':'reply','id':request['id'],'result':value,'bus_id':bus_id,'owner':owner,'pid':binding['process_id'],'start_ticks':binding['process_start'],'epoch':time.time()})
except Exception:
 failed=True
 # Never expose arbitrary method errors, service text, paths or input in stderr.
 try:emit({'kind':'error','reason':'D-Bus call or binding failed'})
 except BrokenPipeError:pass
finally:
 if bus:
  try:bus.close_sync(None)
  except GLib.Error:pass
 try:emit({'kind':'closed','failed':failed})
 except BrokenPipeError:pass
sys.exit(1 if failed else 0)
