"""Test the recorder boundary without personal evidence or external packages."""
import hashlib
import http.server
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock
import urllib.error

SOURCE = Path(__file__).resolve().parents[2] / 'integrations/bench_export.py'
SPEC = importlib.util.spec_from_file_location('toolify_bench_export_test', SOURCE)
exporter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(exporter)


class RecorderSelection(unittest.TestCase):
    def test_alternate_bootstrap_loads_only_verified_recorder(self):
        with tempfile.TemporaryDirectory() as temporary:
            bootstrap = Path(temporary) / 'custom-install'
            source = bootstrap / 'deps/cua-bench/tracing.py'
            source.parent.mkdir(parents=True)
            content = b"MARKER = 'verified alternate recorder'\n"
            source.write_bytes(content)
            with mock.patch.object(exporter, 'SHA256', hashlib.sha256(content).hexdigest()):
                self.assertEqual(exporter.load_recorder(bootstrap).MARKER, 'verified alternate recorder')
                source.write_bytes(b"raise AssertionError('unverified source executed')\n")
                with self.assertRaisesRegex(RuntimeError, 'integrity mismatch'):
                    exporter.load_recorder(bootstrap)

    def test_missing_recorder_points_to_bootstrap_option(self):
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(RuntimeError, '--bootstrap-dir'):
                exporter.load_recorder(Path(temporary))

    def test_verified_source_is_used_instead_of_stale_matching_bytecode(self):
        with tempfile.TemporaryDirectory() as temporary:
            bootstrap = Path(temporary)
            source = bootstrap / 'deps/cua-bench/tracing.py'
            source.parent.mkdir(parents=True)
            bad = b"MARKER = 'bad!'\n"
            good = b"MARKER = 'safe'\n"
            self.assertEqual(len(bad), len(good))
            source.write_bytes(bad)
            fixed_time = 1600000000
            os.utime(source, (fixed_time, fixed_time))
            py_compile.compile(str(source), doraise=True)
            source.write_bytes(good)
            os.utime(source, (fixed_time, fixed_time))
            with mock.patch.object(exporter, 'SHA256', hashlib.sha256(good).hexdigest()):
                self.assertEqual(exporter.load_recorder(bootstrap).MARKER, 'safe')

    def test_file_replacement_after_read_does_not_change_executed_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            bootstrap = Path(temporary)
            source = bootstrap / 'deps/cua-bench/tracing.py'
            source.parent.mkdir(parents=True)
            good = b"MARKER = 'verified'\n"
            source.write_bytes(good)
            original_read = Path.read_bytes

            def replace_after_read(path):
                contents = original_read(path)
                if path == source:
                    source.write_bytes(b"raise AssertionError('replacement executed')\n")
                return contents

            with mock.patch.object(exporter, 'SHA256', hashlib.sha256(good).hexdigest()), \
                 mock.patch.object(Path, 'read_bytes', replace_after_read):
                self.assertEqual(exporter.load_recorder(bootstrap).MARKER, 'verified')

    def test_cli_passes_selected_or_default_directory(self):
        class StopAfterSelection(Exception):
            pass
        pil = types.ModuleType('PIL')
        pil.Image = object()
        base_args = ['bench_export.py', '--run', 'fixture', '--account', 'fixture', '--output', 'unused']
        for extra, expected in (([], exporter.ROOT / 'work'), (['--bootstrap-dir', '/tmp/fixture-install'], Path('/tmp/fixture-install'))):
            with self.subTest(extra=extra), mock.patch.object(sys, 'argv', base_args + extra), \
                 mock.patch.dict(sys.modules, {'PIL': pil}), \
                 mock.patch.object(exporter, 'load_recorder', side_effect=StopAfterSelection) as selected:
                with self.assertRaises(StopAfterSelection):
                    exporter.main()
                selected.assert_called_once_with(expected)


class FakeTraceDataset:
    def __init__(self, rows=None, on_save=None):
        self.rows = rows if rows is not None else [
            {'event_name': 'capture.coverage', 'data_json': '{"fixture":true}',
             'trajectory_id': 'fixture-run', 'timestamp': 'synthetic-time', 'data_images': []}
        ]
        self.on_save = on_save

    def __len__(self): return len(self.rows)
    def __iter__(self): return iter(self.rows)
    def select_columns(self, names):
        return [{name: row[name] for name in names} for row in self.rows]
    def save_to_disk(self, path):
        Path(path).mkdir()
        (Path(path) / 'state.json').write_text('generated trace')
        if self.on_save: self.on_save()


class TracePublication(unittest.TestCase):
    def test_existing_or_symlink_output_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            existing = root / 'existing'; existing.mkdir()
            sentinel = existing / 'sentinel'; sentinel.write_text('preserve')
            symlink = root / 'link'; symlink.symlink_to(existing, target_is_directory=True)
            dangling = root / 'dangling'; dangling.symlink_to(root / 'absent', target_is_directory=True)
            for output in (existing, symlink, dangling):
                with self.subTest(output=output), self.assertRaisesRegex(RuntimeError, 'overwrite'):
                    exporter.validate_output(output)
            self.assertEqual(sentinel.read_text(), 'preserve')
            self.assertFalse((root / 'absent').exists())

    def test_symlink_parent_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); real = root / 'real'; real.mkdir()
            link = root / 'parent'; link.symlink_to(real, target_is_directory=True)
            with self.assertRaisesRegex(RuntimeError, 'parent'):
                exporter.validate_output(link / 'trace')
            self.assertEqual(list(real.iterdir()), [])

    def test_competing_output_is_never_written(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); victim = root / 'victim'; victim.mkdir()
            sentinel = victim / 'state.json'; sentinel.write_text('preserve')
            output = root / 'trace'
            dataset = FakeTraceDataset(on_save=lambda: output.symlink_to(victim, target_is_directory=True))
            datasets = types.ModuleType('datasets'); datasets.load_from_disk = lambda path: FakeTraceDataset()
            with mock.patch.dict(sys.modules, {'datasets': datasets}):
                with self.assertRaisesRegex(ValueError, 'already exist'):
                    exporter.save_verified_trace(dataset, output, 1, 0, [[]])
            self.assertTrue(output.is_symlink())
            self.assertEqual(sentinel.read_text(), 'preserve')
            self.assertEqual(sorted(p.name for p in victim.iterdir()), ['state.json'])
            self.assertFalse(any(p.name.startswith('.bench-export-') for p in root.iterdir()))

    def test_roundtrip_failure_leaves_no_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); output = root / 'trace'
            datasets = types.ModuleType('datasets'); datasets.load_from_disk = lambda path: FakeTraceDataset([])
            with mock.patch.dict(sys.modules, {'datasets': datasets}):
                with self.assertRaisesRegex(RuntimeError, 'row count mismatch'):
                    exporter.save_verified_trace(FakeTraceDataset(), output, 1, 0, [[]])
            self.assertFalse(output.exists())
            self.assertEqual(list(root.iterdir()), [])

    def test_altered_or_reordered_metadata_is_refused(self):
        first = {'event_name': 'first', 'data_json': '{"value":1}', 'trajectory_id': 'run', 'timestamp': 't1', 'data_images': []}
        second = {'event_name': 'second', 'data_json': '{"value":2}', 'trajectory_id': 'run', 'timestamp': 't2', 'data_images': []}
        for label, rows in [('changed', [dict(first, data_json='{"value":3}'), second]), ('reordered', [second, first])]:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary); output = root / 'trace'
                datasets = types.ModuleType('datasets'); datasets.load_from_disk = lambda path: FakeTraceDataset(rows)
                with mock.patch.dict(sys.modules, {'datasets': datasets}):
                    with self.assertRaisesRegex(RuntimeError, 'metadata mismatch'):
                        exporter.save_verified_trace(FakeTraceDataset([first, second]), output, 2, 0, [[], []])
                self.assertFalse(output.exists())
                self.assertEqual(list(root.iterdir()), [])

    def test_image_redistribution_between_rows_is_refused(self):
        class Image:
            size = (1, 1)
            def convert(self, mode):
                if mode != 'RGBA': raise AssertionError(mode)
                return self
            def tobytes(self): return b'generated-pixels'
        first = {'event_name': 'first', 'data_json': '{}', 'trajectory_id': 'run', 'timestamp': 't1', 'data_images': [Image()]}
        second = {'event_name': 'second', 'data_json': '{}', 'trajectory_id': 'run', 'timestamp': 't2', 'data_images': []}
        swapped = [dict(first, data_images=[]), dict(second, data_images=[Image()])]
        expected = [[(1, 1, hashlib.sha256(b'generated-pixels').hexdigest())], []]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); output = root / 'trace'
            datasets = types.ModuleType('datasets'); datasets.load_from_disk = lambda path: FakeTraceDataset(swapped)
            with mock.patch.dict(sys.modules, {'datasets': datasets}):
                with self.assertRaisesRegex(RuntimeError, 'event association mismatch'):
                    exporter.save_verified_trace(FakeTraceDataset([first, second]), output, 2, 1, expected)
            self.assertFalse(output.exists())
            self.assertEqual(list(root.iterdir()), [])

    def test_image_dimension_change_is_refused(self):
        class Image:
            def __init__(self, size): self.size = size
            def convert(self, mode): return self
            def tobytes(self): return b'same-pixel-bytes'
        original = {'event_name': 'screenshot', 'data_json': '{}', 'trajectory_id': 'run', 'timestamp': 't1', 'data_images': [Image((1, 2))]}
        changed = dict(original, data_images=[Image((2, 1))])
        expected = [[(1, 2, hashlib.sha256(b'same-pixel-bytes').hexdigest())]]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); output = root / 'trace'
            datasets = types.ModuleType('datasets'); datasets.load_from_disk = lambda path: FakeTraceDataset([changed])
            with mock.patch.dict(sys.modules, {'datasets': datasets}):
                with self.assertRaisesRegex(RuntimeError, 'image pixels or event association mismatch'):
                    exporter.save_verified_trace(FakeTraceDataset([original]), output, 1, 1, expected)
            self.assertFalse(output.exists())
            self.assertEqual(list(root.iterdir()), [])

    def test_completed_trace_publishes_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); output = root / 'trace'
            datasets = types.ModuleType('datasets'); datasets.load_from_disk = lambda path: FakeTraceDataset()
            with mock.patch.dict(sys.modules, {'datasets': datasets}):
                exporter.save_verified_trace(FakeTraceDataset(), output, 1, 0, [[]])
                with self.assertRaisesRegex(RuntimeError, 'overwrite'):
                    exporter.save_verified_trace(FakeTraceDataset(), output, 1, 0, [[]])
            self.assertEqual((output / 'state.json').read_text(), 'generated trace')
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)
            self.assertEqual(sorted(p.name for p in root.iterdir()), ['trace'])


class TokenTransport(unittest.TestCase):
    def test_invalid_remote_url_fails_before_reading_token(self):
        args = ['bench_export.py', '--run', 'fixture', '--account', 'fixture', '--output', 'unused',
                '--url', 'https://example.invalid:1234', '--token-file', '/missing-token']
        with mock.patch.object(sys, 'argv', args), self.assertRaisesRegex(ValueError, '127.0.0.1'):
            exporter.main()

    def test_search_and_artifact_requests_refuse_redirects_and_ambient_proxy(self):
        received = []
        class RedirectTarget(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                received.append(('target', self.headers.get('Authorization')))
                self.send_response(200); self.end_headers()
            def log_message(self, *args): pass

        class Proxy(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                received.append(('proxy', self.headers.get('Authorization')))
                self.send_response(200); self.end_headers()
            def log_message(self, *args): pass

        redirect_operation = {'value': ''}
        class Origin(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                payload = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                operation = payload['operation']
                received.append((operation, self.headers.get('Authorization')))
                if operation == redirect_operation['value']:
                    self.send_response(302)
                    self.send_header('Location', f'http://127.0.0.1:{target.server_port}/redirect')
                    self.end_headers()
                    return
                body = json.dumps({'result': {'events': [
                    {'kind': 'ui.screenshot', 'run_id': 'fixture-run', 'id': 'event', 'sequence': 1}
                ], 'pagination': {'has_more': False}}}).encode()
                self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
            def log_message(self, *args): pass

        servers = []
        def start(handler):
            server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start(); servers.append((server, thread))
            return server
        target = start(RedirectTarget)
        proxy = start(Proxy)
        origin = start(Origin)
        self.addCleanup(lambda: [(server.shutdown(), server.server_close(), thread.join(timeout=5)) for server, thread in servers])
        class FakeTracing:
            def __init__(self, env): pass
            def start(self, run): pass
        pil = types.ModuleType('PIL'); pil.Image = object()
        with tempfile.TemporaryDirectory() as temporary:
            token = Path(temporary) / 'token'; token.write_text('synthetic-token')
            args = ['bench_export.py', '--run', 'fixture-run', '--account', 'fixture', '--output', str(Path(temporary) / 'output'),
                    '--url', f'http://127.0.0.1:{origin.server_port}', '--token-file', str(token), '--include-images']
            proxy_env = {'http_proxy': f'http://127.0.0.1:{proxy.server_port}', 'HTTP_PROXY': f'http://127.0.0.1:{proxy.server_port}', 'no_proxy': '', 'NO_PROXY': ''}
            for operation in ('evidence.search', 'evidence.artifact'):
                with self.subTest(operation=operation), mock.patch.object(sys, 'argv', args), \
                     mock.patch.dict(os.environ, proxy_env), mock.patch.dict(sys.modules, {'PIL': pil}), \
                     mock.patch.object(exporter, 'load_recorder', return_value=types.SimpleNamespace(Tracing=FakeTracing)):
                    redirect_operation['value'] = operation
                    with self.assertRaises(urllib.error.HTTPError) as error:
                        exporter.main()
                    self.assertEqual(error.exception.code, 302)
        self.assertTrue(any(entry[0] == 'evidence.search' for entry in received))
        self.assertTrue(any(entry[0] == 'evidence.artifact' for entry in received))
        self.assertFalse(any(entry[0] in ('target', 'proxy') for entry in received))


if __name__ == '__main__':
    unittest.main()
