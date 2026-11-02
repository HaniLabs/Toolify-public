import json
from pathlib import Path
import tempfile
from unittest.mock import patch
from integrations.android.test_attached_transport import BoundTransportTests
from integrations.android.remote_host import observe, configuration, PROTOCOL

class RemoteInventoryTests(BoundTransportTests):
    async def test_host_only_inventory(self):
        request={'protocol':PROTOCOL,'nonce':'a'*64}
        with patch('subprocess.run',side_effect=AssertionError('no process launch')), patch('integrations.android.attached_transport.AttachedTransport.connect',side_effect=AssertionError('no device selection')):
            result=await observe({'host_id':'12345678-1234-1234-1234-123456789abc','adb_address':self.address},request)
        self.assertEqual(self.commands,['host:version','host:devices-l'])
        self.assertEqual(result['inventory'],self.rows.decode())
        self.assertEqual(result['nonce'],request['nonce'])
        self.assertEqual(self.shells,[])
    async def test_bad_request_precedes_network(self):
        for request in [{},{'protocol':PROTOCOL,'nonce':'bad'},{'protocol':PROTOCOL,'nonce':'a'*64,'command':'shell'}]:
            with self.assertRaises(ValueError):await observe({'adb_address':self.address},request)
        self.assertEqual(self.commands,[])
    async def test_configuration_file_boundary(self):
        with tempfile.TemporaryDirectory() as root:
            p=Path(root)/'host.json';p.write_text(json.dumps({'host_id':'12345678-1234-1234-1234-123456789abc','adb_address':self.address}));p.chmod(0o600)
            self.assertEqual(configuration(str(p))['adb_address'],self.address)
            link=Path(root)/'link';link.symlink_to(p)
            with self.assertRaises(ValueError):configuration(str(link))
            p.chmod(0o644)
            with self.assertRaises(ValueError):configuration(str(p))
