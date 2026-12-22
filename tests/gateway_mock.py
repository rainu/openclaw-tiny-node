"""Shared helpers for tests that drive the node against a local mock Gateway.

The node runs natively (TINY_NODE_BIN) or, with --router, as the ARM binary
on a router over SSH; see docs/development.md.
"""
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import sys

from test_mock import send_frame, recv_frame

ROOT = Path(__file__).resolve().parent.parent
BIN = os.environ.get('TINY_NODE_BIN', str(ROOT / 'build' / 'tiny-node-native'))
ROUTER_BIN = os.environ.get('TINY_TEST_ROUTER_BIN', '/tmp/nyx-tiny-node-armv7')
REMOTE = '--router' in sys.argv


class Gateway:
    """TLS listener plus node process; use as a context manager."""

    def __init__(self, node_args, seconds=15):
        self.node_args = node_args
        self.seconds = seconds
        self.name = os.environ['TINY_TEST_PI_DNS'] if REMOTE else 'localhost'
        self.bind = os.environ['TINY_TEST_PI_BIND'] if REMOTE else '127.0.0.1'
        self.router = os.environ.get('TINY_TEST_ROUTER_SSH') if REMOTE else None

    def __enter__(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-noenc',
                        '-keyout', str(root/'key'), '-out', str(root/'cert'),
                        '-days', '1', '-subj', '/CN='+self.name,
                        '-addext', 'subjectAltName=DNS:'+self.name],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(root/'cert'), str(root/'key'))
        self.listener = self._listen(0)
        port = self.port = self.listener.getsockname()[1]
        url = f'wss://{self.name}:{port}/'
        if REMOTE:
            subprocess.run(['scp', '-O', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                            str(root/'cert'), self.router+':/tmp/nyx-tiny-mock.crt'], check=True)
            command = ('rm -rf /tmp/nyx-tiny-mock-state; mkdir -m 700 -p /tmp/nyx-tiny-mock-state; '
                       f'timeout {self.seconds} env SSL_CERT_FILE=/tmp/nyx-tiny-mock.crt '
                       f'{ROUTER_BIN} --url {url} --state-dir /tmp/nyx-tiny-mock-state '
                       + ' '.join(self.node_args))
            self.process = subprocess.Popen(
                ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', self.router, command],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        else:
            state = root/'state'
            state.mkdir(mode=0o700)
            env = dict(os.environ, SSL_CERT_FILE=str(root/'cert'))
            self.process = subprocess.Popen([BIN, '--url', url, '--state-dir', str(state),
                                             *self.node_args], env=env,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return self

    def _listen(self, port):
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((self.bind, port))
        listener.listen(2)
        return listener

    def refuse_connections(self, seconds):
        """Stop listening for a while so reconnect attempts are refused."""
        self.listener.close()
        time.sleep(seconds)
        self.listener = self._listen(self.port)

    def __exit__(self, *exc):
        self.process.kill()
        self.stderr = self.process.communicate()[1].decode(errors='replace')
        self.listener.close()
        self.tmp.cleanup()

    def accept(self, token=None):
        """Accept one node connection and finish the handshake."""
        self.listener.settimeout(20)
        conn = self.context.wrap_socket(self.listener.accept()[0], server_side=True)
        conn.settimeout(15)
        data = b''
        while b'\r\n\r\n' not in data:
            data += conn.recv(1)
        key = [line.split(':', 1)[1].strip() for line in data.decode().split('\r\n')
               if line.lower().startswith('sec-websocket-key:')][0]
        accept = base64.b64encode(hashlib.sha1(
            (key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
        conn.sendall(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
                      'Connection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n').encode())
        send_frame(conn, {'type': 'event', 'event': 'connect.challenge',
                          'payload': {'nonce': 'n-'+str(time.time()), 'ts': int(time.time()*1000)}})
        connect = recv_frame(conn)
        assert connect['method'] == 'connect', connect
        auth = {'role': 'node', 'scopes': []}
        if token:
            auth['deviceToken'] = token
        send_frame(conn, {'type': 'res', 'id': connect['id'], 'ok': True,
                          'payload': {'type': 'hello-ok', 'auth': auth}})
        return conn, connect['params']


class Node:
    """One accepted connection with request helpers."""

    def __init__(self, conn, connect):
        self.conn = conn
        self.connect = connect
        self.device_id = connect['device']['id']
        self.counter = 0

    def send(self, command, params, request_id=None):
        self.counter += 1
        request_id = request_id or f'r{self.counter}'
        send_frame(self.conn, {'type': 'event', 'event': 'node.invoke.request', 'payload':
                               {'id': request_id, 'nodeId': self.device_id, 'command': command,
                                'paramsJSON': json.dumps(params)}})
        return request_id

    def result(self):
        frame = recv_frame(self.conn)
        assert frame['method'] == 'node.invoke.result', frame
        send_frame(self.conn, {'type': 'res', 'id': frame['id'], 'ok': True, 'payload': {}})
        return frame['params']

    def call(self, command, params):
        request_id = self.send(command, params)
        result = self.result()
        assert result['id'] == request_id, result
        return result

    def payload(self, command, params):
        """Call a file command; return its payload (also for ok:false)."""
        result = self.call(command, params)
        assert result['ok'], result
        return json.loads(result['payloadJSON'])


def remote_shell(command):
    """Run a shell command where the node runs (router or locally)."""
    if REMOTE:
        return subprocess.run(['ssh', '-o', 'BatchMode=yes', os.environ['TINY_TEST_ROUTER_SSH'],
                               command], capture_output=True, text=True, check=True).stdout
    return subprocess.run(['sh', '-c', command], capture_output=True, text=True,
                          check=True).stdout


def label():
    return 'router' if REMOTE else 'native'
