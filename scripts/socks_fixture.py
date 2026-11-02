"""Controlled SOCKS5 forwarder for routing verifiers, never a product runtime.
Only explicit fixture destinations or public TCP/443 are admitted. No payloads,
credentials or HTTP headers are inspected or logged.
"""
import ipaddress,select,socket,socketserver,struct,threading

class SocksFixture:
 def __init__(self,targets=(),public_https=False):
  self.targets=set(targets);self.public_https=public_https;self.connections=[];self.lock=threading.Lock();self.closed=False
  owner=self
  class Handler(socketserver.BaseRequestHandler):
   def handle(self):
    c=self.request;c.settimeout(6)
    def read(n):
     data=b''
     while len(data)<n:
      value=c.recv(n-len(data))
      if not value:raise EOFError()
      data+=value
     return data
    try:
     version,n=read(2);methods=read(n)
     if version!=5 or 0 not in methods:return
     c.sendall(b'\x05\x00');version,command,reserved,kind=read(4)
     if version!=5 or command!=1 or reserved!=0 or kind not in (1,4):return
     ip=str(ipaddress.ip_address(read(4 if kind==1 else 16)));port=struct.unpack('!H',read(2))[0]
     allowed=(ip,port) in owner.targets or owner.public_https and port==443 and ipaddress.ip_address(ip).is_global
     if not allowed:c.sendall(b'\x05\x02\x00\x01'+b'\x00'*6);return
     with owner.lock:owner.connections.append({'ip':ip,'port':port,'address_type':'IPv4' if kind==1 else 'IPv6'})
     with socket.create_connection((ip,port),timeout=6) as upstream:
      c.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00');c.settimeout(15);upstream.settimeout(15)
      while True:
       ready,_,_=select.select([c,upstream],[],[],15)
       if not ready:return
       for source in ready:
        data=source.recv(65536)
        if not data:return
        (upstream if source is c else c).sendall(data)
    except (OSError,EOFError,ValueError):return
  class Server(socketserver.ThreadingTCPServer):daemon_threads=True;allow_reuse_address=False
  self.server=Server(('127.0.0.1',0),Handler);self.address=f'127.0.0.1:{self.server.server_address[1]}'
  self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
 def route(self):return {'kind':'socks5','address':self.address}
 def snapshot(self):
  with self.lock:return list(self.connections)
 def close(self):
  if not self.closed:self.closed=True;self.server.shutdown();self.server.server_close();self.thread.join(timeout=3)
