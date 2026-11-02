#!/usr/bin/env python3
"""Owned loopback JSON provider for composite browser-outcome validation."""
import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError('duplicate JSON key')
        out[key] = value
    return out


def response(values):
    if not isinstance(values, dict) or set(values) != {'fulfillmentOptionsInput'}:
        raise ValueError('bad root')
    inp = values['fulfillmentOptionsInput']
    if not isinstance(inp, dict) or set(inp) != {'sku', 'buttonState', 'inStorePickup', 'shipping'}:
        raise ValueError('bad input')
    sku = inp['sku']
    button = inp['buttonState']
    pickup = inp['inStorePickup']
    shipping = inp['shipping']
    if not isinstance(button, dict) or set(button) != {'context', 'destinationZipCode', 'fulfillmentOption', 'storeId'}:
        raise ValueError('bad button input')
    zip_code, store = button['destinationZipCode'], button['storeId']
    if not all(isinstance(x, str) for x in (sku, zip_code, store)) or not re.fullmatch(r'[0-9]{7}', sku) or not re.fullmatch(r'[0-9]{5}', zip_code) or not re.fullmatch(r'[0-9]{1,6}', store):
        raise ValueError('bad values')
    if button['context'] != 'PDP' or button['fulfillmentOption'] != 'PICKUP' or pickup != {'storeId': store} or shipping != {'destinationZipCode': zip_code}:
        raise ValueError('inconsistent composite values')
    if sku not in ('1111111', '2222222', '3333333', '4444444', '5555555'):
        raise ValueError('unknown fixture SKU')
    inventory = sku != '2222222'
    ship = sku != '2222222'
    result = {'data': {'fulfillmentOptions': {
        'ispuDetails': [{'sku': sku, 'store': {'storeId': store, 'name': 'Fixture Store', 'zip':'55113'},
                         'ispuAvailability': [{'condition': 'NEW', 'pickupEligible': True,
                                               'instoreInventoryAvailable': inventory}]}],
        'shippingDetails': [{'sku': sku, 'destinationZipCode': zip_code,
                             'shippingAvailability': [{'condition': 'NEW', 'shippingEligible': ship}]}]
    }}, 'padding': 'x' * 2000}
    records = result['data']['fulfillmentOptions']
    if sku == '4444444':
        records['ispuDetails'].append(dict(records['ispuDetails'][0]))
    if sku == '5555555':
        records['shippingDetails'][0]['sku'] = '9999999'
    return result


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        try:
            query = parse_qs(url.query, keep_blank_values=True, strict_parsing=True)
            if url.path != '/fulfillment' or set(query) != {'variables'} or len(query['variables']) != 1:
                raise ValueError('unexpected query')
            variables = json.loads(query['variables'][0], object_pairs_hook=unique_object)
            raw = json.dumps(response(variables), separators=(',', ':')).encode()
        except (ValueError, TypeError, KeyError):
            raw = b'{"error":"invalid fixture request"}'
            self.send_response(400)
        else:
            self.send_response(200)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', required=True, type=int)
    options = parser.parse_args()
    ThreadingHTTPServer(('127.0.0.1', options.port), Handler).serve_forever()
