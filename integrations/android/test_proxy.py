import unittest
from integrations.android.proxy import ProxyGuard,validate,KEYS

class Transport:
 def __init__(self):
  self.values=dict(zip(KEYS,['null','null','0','','']));self.writes=[]
 async def send(self,action,command):
  self_test=command.split()
  if self_test[:3]==['settings','get','global']:
   return {'returncode':0,'stdout':self.values[self_test[3]]+'\n'}
  if self_test[:4]==['settings','put','global','http_proxy']:
   value=self_test[4];self.writes.append(value);host,port=value.split(':');self.values=dict(zip(KEYS,[value,host,port,'','']))
   return {'returncode':0,'stdout':''}
  raise AssertionError(command)

class ProxyConfiguration(unittest.IsolatedAsyncioTestCase):
 async def test_apply_idempotency_drift_and_direct_reset(self):
  t=Transport();p=ProxyGuard(t,{'kind':'http','address':'10.0.2.2:8080'})
  await p.apply();await p.apply();self.assertEqual(t.writes,['10.0.2.2:8080']);await p.check()
  t.values['global_http_proxy_exclusion_list']='example.com'
  with self.assertRaises(RuntimeError):await p.check()
  t.values['global_http_proxy_exclusion_list']='';t.values['global_proxy_pac_url']='https://example.com/proxy.pac'
  with self.assertRaises(RuntimeError):await p.check()
  direct=ProxyGuard(t,{'kind':'direct'});await direct.apply();await direct.check();self.assertEqual(t.writes[-1],':0')
 async def test_failure_does_not_claim_applied(self):
  class Failure(Transport):
   async def send(self,action,command):return {'returncode':1,'stdout':'private details'}
  with self.assertRaisesRegex(RuntimeError,'observation failed'):await ProxyGuard(Failure(),{'kind':'direct'}).apply()
 def test_configuration_refusal(self):
  for v in [{'kind':'http','address':'host:8080'},{'kind':'http','address':'10.0.2.2:0080'},{'kind':'http','address':'0.0.0.0:80'},{'kind':'http','address':'224.1.2.3:80'},{'kind':'direct','password':'secret'},{'kind':'http','address':'10.0.2.2:80;id'}]:
   with self.assertRaises(ValueError):validate(v)

class DeviceProxyAuthority(unittest.IsolatedAsyncioTestCase):
 async def test_drift_invalidates_refs_before_input(self):
  from integrations.android.bridge import Device
  from integrations.android.test_bridge import Fake
  class Guard:
   async def check(self):raise RuntimeError('Android proxy preference changed')
  f=Fake();d=Device(f,f,'org.example.app','emulator-5554','boot',proxy_guard=Guard())
  d.snapshot_id='snapshot';d.refs={'n1':(10,20)}
  with self.assertRaises(RuntimeError):await d.call('android_tap',{'snapshot_id':'snapshot','ref':'n1'})
  self.assertEqual(d.refs,{});self.assertEqual(d.snapshot_id,'');self.assertFalse(any(isinstance(c,tuple) for c in f.commands))
