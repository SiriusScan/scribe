#!/usr/bin/env python3
"""Original local fixtures; exercise the installed HTTP service from another process.

Run it on the service's own host: the fixtures listen on 127.0.0.1.
SCRIBE_URL         service URL, default http://127.0.0.1:8080/run
SCRIBE_TOKEN_FILE  bearer token file; also checks that callers without it are refused
"""
import http.client
import json
import os
import socket
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

URL = urlsplit(os.environ.get('SCRIBE_URL') or 'http://127.0.0.1:8080/run')
TOKEN_FILE = os.environ.get('SCRIBE_TOKEN_FILE')
PROBE = '''return {api_version=1, action=function(target,args)
  if args.banner then return {data=sirius.call("tcp.exchange")} end
  local r=sirius.call("http.get", "/" .. args.mode)
  if r.body == "unknown" then return {data={body=r.body}} end
  return {verdict=r.body, data={body=r.body}}
end}'''

class HTTP(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.path[1:].encode())
    def log_message(self, *args):
        pass

class Banner(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b'SCRIBE fixture banner\r\n')

def check_url():
    try:
        valid = URL.scheme in ('http', 'https') and URL.hostname and URL.port != 0
    except ValueError:  # the port is not a number from 0 to 65535
        valid = False
    if not valid:
        sys.exit('SCRIBE_URL must include a host, such as http://192.0.2.10:18081/run')

def read_token():
    if not TOKEN_FILE:
        return None
    with open(TOKEN_FILE, 'rb') as f:
        token = f.read(4097).strip()
    # Never include the value in a message.
    if not token or not all(0x21 <= byte <= 0x7e for byte in token):
        sys.exit('SCRIBE_TOKEN_FILE does not hold exactly one token')
    return token.decode('ascii')

def wait_for_listener():
    """systemd reports a Type=simple unit as started before it listens."""
    port = URL.port or (443 if URL.scheme == 'https' else 80)
    deadline = time.monotonic() + 5
    while True:
        try:
            socket.create_connection((URL.hostname, port), timeout=1).close()
            return
        except OSError as err:
            if time.monotonic() >= deadline:
                sys.exit(f'{URL.hostname}:{port} is not accepting connections: {err}')
            time.sleep(0.1)

def post(mode, port, token):
    """Direct connection: ignores proxy variables and redirects, so the token goes nowhere else."""
    args = ['--dialect', 'sirius', '--host', '127.0.0.1', '--port', str(port),
            '--args', json.dumps({'mode': mode, 'banner': mode == 'banner'})]
    body = json.dumps({'args': args, 'scripts': [{'id': 'smoke-probe.lua', 'source': PROBE}]})
    headers = {'Content-Type': 'application/json'}
    if token is not None:
        headers['Authorization'] = 'Bearer ' + token
    connect = http.client.HTTPSConnection if URL.scheme == 'https' else http.client.HTTPConnection
    connection = connect(URL.hostname, URL.port, timeout=15)
    try:
        connection.request('POST', URL.path or '/', body=body.encode(), headers=headers)
        response = connection.getresponse()
        return response.status, response.read().decode()
    finally:
        connection.close()

check_url()
token = read_token()
wait_for_listener()
web = ThreadingHTTPServer(('127.0.0.1', 0), HTTP)
tcp = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Banner)
for server in (web, tcp):
    threading.Thread(target=server.serve_forever, daemon=True).start()
try:
    if token is not None:
        for case, wrong in (('no_token', None), ('wrong_token', 'x' * 64)):
            status, _ = post('vulnerable', web.server_address[1], wrong)
            if status != 401:
                sys.exit(f'{case}: expected HTTP 401, got {status}')
            print(json.dumps({'case': case, 'http_status': status}))
    for mode in ('vulnerable', 'not_vulnerable', 'unknown', 'banner'):
        status, body = post(mode, (tcp if mode == 'banner' else web).server_address[1], token)
        if status != 200:
            sys.exit(f'{mode}: expected HTTP 200, got {status}: {body.strip()[:500]}')
        records = [json.loads(line) for line in body.splitlines() if line.strip()]
        assert len(records) == 1, records
        result = records[0]
        assert result['status'] == 'completed', result
        assert result['verdict'] == ('unknown' if mode == 'banner' else mode), result
        if mode == 'banner':
            assert result['output']['data']['data'] == 'SCRIBE fixture banner\r\n', result
        print(json.dumps({'case': mode, 'result': result}))
finally:
    web.shutdown()
    tcp.shutdown()
    web.server_close()
    tcp.server_close()
