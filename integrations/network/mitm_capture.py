"""Owned loopback HTTP collector. No device control, CA installation or TLS MITM."""
import asyncio,base64,collections,ipaddress,json,os,sys,tempfile,threading,time
from urllib.parse import urlsplit
from mitmproxy import http,options,version
from mitmproxy.tools.dump import DumpMaster

PIN='12.3.0'
BODY=65536
HEADER=32768
EVENTS=5000
BYTES=8*1024*1024

def validate(config):
    if not isinstance(config,dict) or set(config)-{'origins','listen_port','emulator_host_alias'}:
        raise ValueError('Invalid capture configuration')
    port=config.get('listen_port',0)
    if type(port) is not int or not 0<=port<=65535:raise ValueError('Invalid listener port')
    origins=config.get('origins')
    if not isinstance(origins,list) or not 1<=len(origins)<=16 or len(set(origins))!=len(origins):raise ValueError('Invalid origin selection')
    for origin in origins:
        u=urlsplit(origin)
        if u.scheme!='http' or u.username or u.password or u.path or u.query or u.fragment or not u.port:raise ValueError('Explicit HTTP IPv4 origin required')
        ip=ipaddress.IPv4Address(u.hostname)
        if ip.is_unspecified or ip.is_multicast or str(ip)=='255.255.255.255' or origin!=f'http://{ip}:{u.port}':raise ValueError('Invalid HTTP origin')
    if type(config.get('emulator_host_alias',False)) is not bool:raise ValueError('Invalid alias option')
    return {'origins':origins,'listen_port':port,'emulator_host_alias':config.get('emulator_host_alias',False)}

class Capture:
    def __init__(self,master,config,queue):
        self.master,self.config,self.queue=master,validate(config),queue
        self.missing=collections.Counter();self.events=0;self.bytes=0;self.clients=set();self.flows=set()
        self.allowed=set()
        for origin in self.config['origins']:
            u=urlsplit(origin);host='127.0.0.1' if self.config['emulator_host_alias'] and u.hostname=='10.0.2.2' else u.hostname
            self.allowed.add((host,u.port))
    async def running(self):
        addresses=self.master.addons.get('proxyserver').listen_addrs()
        if len(addresses)!=1 or addresses[0][0]!='127.0.0.1':raise RuntimeError('Unexpected proxy listener')
        await self.queue.put({'kind':'ready','version':version.VERSION,'listen':list(addresses[0][:2])})
    def client_connected(self,client):
        if len(self.clients)>=16:client.error='Capture connection budget';self.missing['connection_budget']+=1
        else:self.clients.add(client.id)
    def client_disconnected(self,client):self.clients.discard(client.id)
    def server_connect(self,data):
        address=data.server.address
        if self.config['emulator_host_alias'] and address and address[0]=='10.0.2.2':address=('127.0.0.1',address[1])
        if address not in self.allowed:data.server.error='Destination outside selected capture origins';self.missing['destination_refused']+=1
        else:data.server.address=address
    def http_connect(self,flow):
        flow.response=http.Response.make(403,b'TLS tunneling is unavailable');self.missing['connect_refused']+=1
    def requestheaders(self,flow):
        request=flow.request
        origin=f'{request.scheme}://{request.host}:{request.port}'
        if origin not in self.config['origins'] or request.headers.get('upgrade') or request.method=='CONNECT':
            flow.response=http.Response.make(403,b'Outside capture policy');self.missing['request_refused']+=1;return
        if len(self.flows)>=16:
            flow.response=http.Response.make(503,b'Capture concurrency budget');self.missing['flow_budget']+=1;return
        self.flows.add(flow.id);flow.metadata['capture_origin']=origin
        if self.config['emulator_host_alias'] and request.host=='10.0.2.2':flow.server_conn.address=('127.0.0.1',request.port)
    def message(self,message):
        raw=message.raw_content
        headers=list(message.headers.fields)
        size=sum(len(k)+len(v) for k,v in headers)
        result={'headers':[[base64.b64encode(k).decode(),base64.b64encode(v).decode()] for k,v in headers] if size<=HEADER else [],'header_bytes':size,'body_bytes':len(raw) if raw is not None else None,'body_base64':base64.b64encode(raw).decode() if raw is not None and len(raw)<=BODY else None}
        if size>HEADER:self.missing['header_omitted']+=1;result['headers_omitted']=True
        if raw is None or len(raw)>BODY:self.missing['body_omitted']+=1;result['body_omitted']=True
        return result
    def finish(self,flow,failed):
        if flow.id not in self.flows:return
        self.flows.remove(flow.id)
        if self.events>=EVENTS:self.missing['event_budget']+=1;return
        req=flow.request
        # URL/header/body originals stay on the private pipe; Go encrypts them.
        row={'kind':'flow','flow_id':flow.id,'origin':flow.metadata['capture_origin'],'method':req.method,'status':flow.response.status_code if flow.response else 0,'failed':failed,'started':req.timestamp_start,'finished':time.time(),'client_id':flow.client_conn.id,'client_peer':list(flow.client_conn.peername[:2]),'server_peer':list(flow.server_conn.peername[:2]) if flow.server_conn.peername else None,'url':req.pretty_url,'request':self.message(req),'response':self.message(flow.response) if flow.response else None,'server_address':list(flow.server_conn.address)}
        encoded=json.dumps(row,separators=(',',':'))
        if len(encoded)>400000:self.missing['frame_budget']+=1;return
        if self.bytes+len(encoded)>BYTES:self.missing['byte_budget']+=1;return
        try:self.queue.put_nowait(row)
        except asyncio.QueueFull:self.missing['helper_queue_full']+=1;return
        self.events+=1;self.bytes+=len(encoded)
    def response(self,flow):self.finish(flow,False)
    def error(self,flow):self.finish(flow,True)

async def main():
    os.umask(0o077)
    if version.VERSION!=PIN:raise RuntimeError('Unsupported mitmproxy runtime')
    first=sys.stdin.buffer.readline(8193)
    if not first:return
    if len(first)>8192:raise ValueError('Startup frame bound')
    config=validate(json.loads(first));loop=asyncio.get_running_loop();holder={}
    def watch_parent():
        sys.stdin.buffer.read(1)
        # EOF or unexpected input ends this single capture. The watchdog also
        # bounds parent-loss shutdown if an addon or event loop stops responding.
        timer=threading.Timer(10,lambda:os._exit(3));timer.daemon=True;timer.start()
        if 'master' in holder:holder['master'].shutdown()
    with tempfile.TemporaryDirectory(prefix='workflow-mitm-') as private:
        master=DumpMaster(options.Options(listen_host='127.0.0.1',listen_port=config['listen_port'],confdir=private,mode=['regular']),with_termlog=False,with_dumper=False)
        master.options.update(connection_strategy='lazy',body_size_limit='1m',stream_large_bodies='64k',http2=False,websocket=False,rawtcp=False,block_global=True,onboarding=False)
        # Never consume the same stdin through mitmproxy's optional replay addon.
        master.addons.remove(master.addons.get('readfilestdin'))
        holder['master']=master;queue=asyncio.Queue(maxsize=128);capture=Capture(master,config,queue);master.addons.add(capture)
        async def writer():
            while True:
                row=await queue.get()
                if row is None:return
                data=(json.dumps(row,separators=(',',':'))+'\n').encode()
                def write():sys.stdout.buffer.write(data);sys.stdout.buffer.flush()
                try:await asyncio.to_thread(write)
                except (BrokenPipeError,OSError):master.shutdown();return
        output=asyncio.create_task(writer());running=asyncio.create_task(master.run())
        # run() clears should_exit before its first await; begin EOF watching after
        # that point so an early closed pipe cannot lose the shutdown signal.
        await asyncio.sleep(0);threading.Thread(target=watch_parent,daemon=True).start()
        try:await running
        finally:
            if capture.flows:capture.missing['incomplete_at_stop']+=len(capture.flows)
            await queue.put({'kind':'coverage','events':capture.events,'bytes':capture.bytes,'missing':dict(capture.missing)})
            await queue.put(None);await output

if __name__=='__main__':
    try:asyncio.run(main())
    except BaseException:
        # Library errors can contain credentials and URLs. Parent records failure
        # without forwarding those strings to ordinary evidence or stdout.
        sys.exit(1)
