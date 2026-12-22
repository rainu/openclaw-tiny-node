#!/usr/bin/env python3
"""Concurrent system.run, responsiveness during long commands, job limit.

Runs against a local WSS mock Gateway, or with --router the ARM binary on a
router over SSH (see docs/development.md).
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import sys

from test_mock import send_frame, recv_frame

ROOT = Path(__file__).resolve().parent.parent
BIN = os.environ.get('TINY_NODE_BIN', str(ROOT / 'build' / 'tiny-node-native'))
ROUTER_BIN = os.environ.get('TINY_TEST_ROUTER_BIN', '/tmp/nyx-tiny-node-armv7')
MAX_JOBS = 8


def recv_control(conn):
    """Read one raw (masked) frame from the node: (opcode, payload)."""
    a, b = conn.recv(2)
    size = b & 127
    if size == 126:
        size = struct.unpack('!H', conn.recv(2))[0]
    mask = conn.recv(4)
    raw = b''
    while len(raw) < size:
        raw += conn.recv(size - len(raw))
    return a & 15, bytes(c ^ mask[i % 4] for i, c in enumerate(raw))


def run():
    remote = '--router' in sys.argv
    name = os.environ['TINY_TEST_PI_DNS'] if remote else 'localhost'
    bind = os.environ['TINY_TEST_PI_BIND'] if remote else '127.0.0.1'
    router = os.environ['TINY_TEST_ROUTER_SSH'] if remote else None
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-noenc',
                        '-keyout', str(root/'key'), '-out', str(root/'cert'),
                        '-days', '1', '-subj', '/CN='+name,
                        '-addext', 'subjectAltName=DNS:'+name],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        state = root/'state'; state.mkdir(mode=0o700)
        listener = socket.socket(); listener.bind((bind, 0)); listener.listen(1)
        port = listener.getsockname()[1]
        if remote:
            subprocess.run(['scp', '-O', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                            str(root/'cert'), router+':/tmp/nyx-tiny-mock.crt'], check=True)
        errors = []

        def server():
            try:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(str(root/'cert'), str(root/'key'))
                conn = context.wrap_socket(listener.accept()[0], server_side=True)
                conn.settimeout(15)
                data = b''
                while b'\r\n\r\n' not in data: data += conn.recv(1)
                key = [line.split(':', 1)[1].strip() for line in data.decode().split('\r\n')
                       if line.lower().startswith('sec-websocket-key:')][0]
                accept = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
                conn.sendall(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n').encode())
                send_frame(conn, {'type': 'event', 'event': 'connect.challenge',
                                  'payload': {'nonce': 'parallel-test', 'ts': int(time.time()*1000)}})
                connect = recv_frame(conn)
                device_id = connect['params']['device']['id']
                send_frame(conn, {'type': 'res', 'id': connect['id'], 'ok': True,
                                  'payload': {'type': 'hello-ok', 'auth': {'role': 'node', 'scopes': []}}})

                def start(request_id, script):
                    send_frame(conn, {'type': 'event', 'event': 'node.invoke.request', 'payload':
                                      {'id': request_id, 'nodeId': device_id, 'command': 'system.run',
                                       'paramsJSON': json.dumps({'command': ['/bin/sh', '-c', script],
                                                                 'timeoutMs': 20000})}})

                def result():
                    frame = recv_frame(conn)
                    assert frame['method'] == 'node.invoke.result', frame
                    send_frame(conn, {'type': 'res', 'id': frame['id'], 'ok': True, 'payload': {}})
                    return frame['params']

                # 1. A slow command must not delay a fast one.
                began = time.monotonic()
                start('slow', 'sleep 3; echo slow')
                start('fast', 'echo fast')
                first = result()
                assert first['id'] == 'fast' and time.monotonic() - began < 2, first
                assert json.loads(first['payloadJSON'])['stdout'] == 'fast\n'

                # 2. The connection answers a ping while the slow command runs.
                conn.sendall(bytes([0x89, 4]) + b'ping')
                opcode, payload = recv_control(conn)
                assert opcode == 0xA and payload == b'ping', (opcode, payload)
                assert time.monotonic() - began < 2, 'pong delayed by running command'

                second = result()
                assert second['id'] == 'slow', second
                assert json.loads(second['payloadJSON'])['stdout'] == 'slow\n'
                assert time.monotonic() - began < 6, 'commands did not overlap'

                # 3. At most MAX_JOBS commands run; the next one is rejected.
                for i in range(MAX_JOBS):
                    start(f'job{i}', 'sleep 2')
                start('extra', 'true')
                rejected = result()
                assert rejected['id'] == 'extra' and not rejected['ok'], rejected
                assert 'too many' in rejected['error']['message'], rejected
                done = {result()['id'] for _ in range(MAX_JOBS)}
                assert done == {f'job{i}' for i in range(MAX_JOBS)}, done
                conn.close()
            except BaseException as exc:
                errors.append(exc)

        thread = threading.Thread(target=server); thread.start()
        if remote:
            command = (f'mkdir -m 700 -p /tmp/nyx-tiny-mock-state; '
                       f'timeout 20 env SSL_CERT_FILE=/tmp/nyx-tiny-mock.crt '
                       f'{ROUTER_BIN} --url wss://{name}:{port}/ '
                       f'--state-dir /tmp/nyx-tiny-mock-state --allow-exec')
            subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                            router, command], capture_output=True, text=True, timeout=30)
        else:
            env = dict(os.environ, SSL_CERT_FILE=str(root/'cert'))
            try:
                subprocess.run([BIN, '--url', f'wss://{name}:{port}/', '--state-dir', str(state),
                                '--allow-exec'], env=env, capture_output=True, timeout=20)
            except subprocess.TimeoutExpired:
                pass
        thread.join(timeout=5)
        if errors: raise errors[0]
        assert not thread.is_alive(), 'mock server did not finish'
        print(('router' if remote else 'native') +
              ' parallel commands, ping during run and job limit: PASS')


if __name__ == '__main__': run()
