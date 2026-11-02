import asyncio,types,unittest
from mitmproxy.test import tflow
from integrations.network.mitm_capture import Capture,validate,BODY,BYTES
class Tests(unittest.TestCase):
 def test_configuration_scope(self):
  for origin in ['https://127.0.0.1:443','http://example.com:80','http://127.0.0.1:80/','http://127.0.0.1:80#private','http://user@127.0.0.1:80','http://224.0.0.1:80']:
   with self.assertRaises(ValueError):validate({'origins':[origin]})
  with self.assertRaises(ValueError):validate({'origins':['http://127.0.0.1:80'],'unexpected':True})
 def test_body_header_and_queue_budgets(self):
  q=asyncio.Queue(maxsize=1);c=Capture(None,{'origins':['http://127.0.0.1:80']},q)
  f=tflow.tflow(resp=True);f.request.host='127.0.0.1';f.request.port=80;f.request.scheme='http';f.client_conn.peername=('127.0.0.1',1234);f.server_conn.address=('127.0.0.1',80)
  c.requestheaders(f);f.response.raw_content=b'x'*(BODY+1);c.response(f)
  row=q.get_nowait();self.assertIsNone(row['response']['body_base64']);self.assertTrue(row['response']['body_omitted'])
  c.requestheaders(f);c.response(f);c.requestheaders(f);c.response(f);self.assertEqual(c.missing['helper_queue_full'],1)
  q.get_nowait();c.bytes=BYTES;c.requestheaders(f);c.response(f);self.assertEqual(c.missing['byte_budget'],1)
 def test_connect_upgrade_and_origin_refusal(self):
  c=Capture(None,{'origins':['http://127.0.0.1:80']},asyncio.Queue(maxsize=1));f=tflow.tflow()
  c.http_connect(f);self.assertEqual(f.response.status_code,403)
  f=tflow.tflow();c.requestheaders(f);self.assertEqual(f.response.status_code,403);self.assertFalse(c.flows)
 def test_remap_and_destination_refusal(self):
  c=Capture(None,{'origins':['http://10.0.2.2:7345'],'emulator_host_alias':True},asyncio.Queue(maxsize=1))
  data=types.SimpleNamespace(server=types.SimpleNamespace(address=('10.0.2.2',7345),error=None));c.server_connect(data);self.assertEqual(data.server.address,('127.0.0.1',7345));self.assertIsNone(data.server.error)
  data.server.address=('127.0.0.1',80);c.server_connect(data);self.assertIsNotNone(data.server.error)
