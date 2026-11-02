#!/usr/bin/env python3
"""Owned, loopback-only JSON provider for the protected observation fixture."""
import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

TEMPERATURES = {'Boston': '18.25', 'London': '12.75', 'Paris': '19.125', 'Berlin': '11.50', 'Duplicate': '13'}
lock = threading.Lock()
serial = 0

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        global serial
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        names = query.get('name', [])
        if url.path != '/lookup' or not names or names[0] not in TEMPERATURES:
            self.send_error(404)
            return
        city = names[0]
        with lock:
            serial += 1
            generation = serial
        # Duplicate keys remain syntactically valid JSON; validation must reject them.
        duplicate = ',"name":"Duplicate"' if city == 'Duplicate' else ''
        raw = ('{"name":' + json.dumps(city) + duplicate + ',"weather":{"temperature":' + TEMPERATURES[city] + '},"generationtime_ms":' + str(generation) + '}').encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def log_message(self, *args):
        pass

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', required=True, type=int)
    ThreadingHTTPServer(('127.0.0.1', parser.parse_args().port), Handler).serve_forever()
