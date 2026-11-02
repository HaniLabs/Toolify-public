#!/usr/bin/env python3
"""Controlled transport and data-shape checks; not public-site validation."""
import base64
import datetime
import http.server
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import threading

root = pathlib.Path(__file__).resolve().parents[2]
pinned_go = root / 'work/tools/go/bin/go'
go = os.environ.get('WORKFLOW_TEST_GO') or (str(pinned_go) if pinned_go.is_file() else shutil.which('go'))
if not go:
    raise SystemExit('Go is required; set WORKFLOW_TEST_GO or install the pinned version on PATH')
geo = b'{"results":[{"name":"Boston","latitude":42.000000000000001,"longitude":-71.5,"id":9007199254740993}],"generationtime_ms":9}'
requests = []
mode = {'bad_weather': False, 'extra_geocoding': False}


def weather_fixture():
    # Build the date when the broker request arrives, not before Go builds.
    today = datetime.datetime.now(datetime.timezone.utc).date()
    return json.dumps({
        'latitude': 42.0, 'longitude': -71.0, 'timezone': 'UTC', 'utc_offset_seconds': 0,
        'current': {'time': f'{today.isoformat()}T09:15', 'temperature_2m': 48.5, 'weather_code': 0},
        'current_units': {'time': 'iso8601', 'temperature_2m': '°F', 'weather_code': 'wmo code'},
        'daily': {'time': [today.isoformat(), (today + datetime.timedelta(days=1)).isoformat()],
                  'temperature_2m_max': [55.9, 57.6], 'temperature_2m_min': [36.9, 30.7], 'weather_code': [3, 3]},
        'daily_units': {'time': 'iso8601', 'temperature_2m_max': '°F', 'temperature_2m_min': '°F', 'weather_code': 'wmo code'},
        'generationtime_ms': 7,
    }).encode()


class Broker(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == '/v1/request'
        assert self.headers['Authorization'] == 'Bearer fixture-token'
        request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        requests.append(request)
        if request['operation'] == 'weather.geocode':
            body = geo.replace(b'}],"generationtime', b'},{"name":"Boston","latitude":41,"longitude":-71}],"generationtime') if mode['extra_geocoding'] else geo
        elif request['operation'] == 'weather.forecast':
            weather = weather_fixture()
            body = weather.replace(b'57.6', b'null') if mode['bad_weather'] else weather
        else:
            raise AssertionError(request)
        data = json.dumps({'status': 200, 'body_base64': base64.b64encode(body).decode()}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Broker)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
env = dict(os.environ, WORKFLOW_BROKER_URL='http://127.0.0.1:' + str(server.server_port), WORKFLOW_BROKER_TOKEN='fixture-token')
env.pop('WORKFLOW_BROKER_SOCKET', None)
try:
    subprocess.run([go, 'test', '-v', str(root / 'examples/open-meteo/forecast.go'),
                    str(root / 'examples/open-meteo/forecast_test.go'),
                    str(root / 'examples/open-meteo/forecast_sandbox_test.go')], cwd=root, check=True, timeout=180)
    with tempfile.TemporaryDirectory(prefix='weather-source-test-') as tmp:
        binaries = {}
        for name in ('geocode', 'forecast'):
            binaries[name] = pathlib.Path(tmp) / name
            subprocess.run([go, 'build', '-o', str(binaries[name]), str(root / 'examples/open-meteo' / (name + '.go'))], cwd=root, check=True)

        def run(name, data):
            return subprocess.run([str(binaries[name])], input=json.dumps(data), capture_output=True, text=True, env=env, timeout=20)

        result = run('geocode', {'city': 'Boston, Massachusetts'})
        assert result.returncode == 0, result.stderr
        assert '42.000000000000001' in result.stdout and '9007199254740993' in result.stdout
        assert list(json.loads(result.stdout)) == ['results']
        assert requests[-1] == {'operation': 'weather.geocode', 'query': {'name': 'Boston, Massachusetts', 'count': '1', 'language': 'en', 'format': 'json'}}
        mode['extra_geocoding'] = True
        assert run('geocode', {'city': 'Boston'}).returncode != 0
        mode['extra_geocoding'] = False

        result = run('forecast', {'latitude': '42.35843', 'longitude': '-71.05977'})
        assert result.returncode == 0, result.stderr
        assert set(json.loads(result.stdout)) == {'latitude', 'longitude', 'timezone', 'current', 'current_units', 'daily', 'daily_units'}
        assert requests[-1]['operation'] == 'weather.forecast'
        assert requests[-1]['query'] == {'latitude': '42.35843', 'longitude': '-71.05977', 'current': 'temperature_2m,weather_code', 'daily': 'temperature_2m_max,temperature_2m_min,weather_code', 'timezone': 'auto', 'forecast_days': '2', 'temperature_unit': 'fahrenheit'}

        before = len(requests)
        assert run('geocode', {'city': 'x'}).returncode != 0
        assert run('geocode', {'city': 'Bos\u0000ton'}).returncode != 0
        assert run('forecast', {'latitude': '91', 'longitude': '0'}).returncode != 0
        for invalid in ('01', '-01', '1.', '.1', '1e2', '+1', '--1', '1.1234567890123'):
            assert run('forecast', {'latitude': invalid, 'longitude': '0'}).returncode != 0
        assert len(requests) == before
        mode['bad_weather'] = True
        assert run('forecast', {'latitude': '42.35843', 'longitude': '-71.05977'}).returncode != 0
        print('Weather source controlled tests passed')
finally:
    server.shutdown()
    thread.join()
    server.server_close()
