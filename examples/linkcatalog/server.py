#!/usr/bin/env python3
"""Local read-only catalog for ordered link outcome integration testing.

The rendered page and JSON API are two representations of controlled fixture
data. The /__test/ endpoints are test harness controls, never broker operations.
"""
import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

ORIGIN = 'http://127.0.0.1:7326'
DATA = [
    ('First result', '/stories/first'), ('Second result', '/stories/second'),
    ('Third result', '/stories/third'), ('Fourth result', '/stories/fourth'),
    ('Fifth result', '/stories/fifth'), ('Sixth result', '/stories/sixth'),
]
state = {'variant': 'normal'}
lock = threading.Lock()


def rows():
    with lock:
        variant = state['variant']
    items = [{'headline': title, 'url': ORIGIN + path} for title, path in DATA]
    if variant == 'changed':
        items[0] = {'headline': 'Updated first result', 'url': ORIGIN + '/stories/updated'}
    elif variant == 'duplicate':
        items[1]['url'] = items[0]['url']
    return items


class Handler(BaseHTTPRequestHandler):
    def response(self, status, content_type, body):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ('/__test/normal', '/__test/changed', '/__test/duplicate'):
            with lock:
                state['variant'] = path.rsplit('/', 1)[1]
            self.response(200, 'text/plain', b'ok')
            return
        items = rows()
        if path == '/api/stories':
            self.response(200, 'application/json', json.dumps({'results': items}).encode())
        elif path == '/':
            cards = ''.join('<li><a href="{}"><span data-editable="headline">{}</span></a></li>'.format(html.escape(x['url'], quote=True), html.escape(x['headline'])) for x in items)
            body = ('<!doctype html><meta charset="utf-8"><title>Link catalog</title>'
                    '<style>body{font:18px system-ui;margin:20px}li{margin:8px}</style>'
                    '<p hidden><a href="/stories/hidden"><span data-editable="headline">Hidden decoy</span></a></p>'
                    '<h1>Latest stories</h1><ol id="results">' + cards + '</ol>').encode()
            self.response(200, 'text/html; charset=utf-8', body)
        else:
            self.response(404, 'text/plain', b'not found')

    def log_message(self, *_args):
        pass


if __name__ == '__main__':
    ThreadingHTTPServer(('127.0.0.1', 7326), Handler).serve_forever()
