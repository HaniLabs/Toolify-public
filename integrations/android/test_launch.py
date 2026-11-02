import unittest
from integrations.android.emulator_launch import guarded_arguments

class LaunchBoundary(unittest.TestCase):
    def test_cua_launch_has_no_grpc(self):
        self.assertEqual(guarded_arguments(['-avd', 'test', '-port', '5554', '-grpc', '8554', '-no-window']),
                         ['-avd', 'test', '-port', '5554', '-no-window', '-grpc-use-jwt'])
    def test_malformed_or_alternative_grpc_refused(self):
        for args in [['-grpc'], ['-grpc', '0'], ['-grpc', '65536'], ['-grpc', '-no-window'],
                     ['-grpc-use-jwt'], ['-grpc=8554']]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                guarded_arguments(args)


class ObservationBoundary(unittest.TestCase):
    def test_requires_unique_visible_settings_label(self):
        from scripts.verify_android import battery_target
        node = '<node text="Battery" package="com.android.settings" bounds="[100,1600][400,1750]"/>'
        self.assertEqual(battery_target('<hierarchy>' + node + '</hierarchy>'), (250, 1675))
        for xml in ['<hierarchy/>', '<hierarchy>' + node * 2 + '</hierarchy>',
                    '<hierarchy>' + node.replace('1750', '1950') + '</hierarchy>',
                    '<hierarchy>' + node.replace('com.android.settings', 'other.app') + '</hierarchy>']:
            with self.subTest(xml=xml), self.assertRaises(RuntimeError):
                battery_target(xml)

if __name__ == '__main__':
    unittest.main()
