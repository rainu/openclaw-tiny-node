"""Mock OpenClaw Gateway for the tiny-node tests.

The node under test runs either natively (TINY_NODE_BIN, default
build/tiny-node-native) or, with --remote, as a binary on another device
that is reached over SSH and connects back to this host:

  TINY_TEST_SSH        SSH target of the device, e.g. root@router.lan
  TINY_TEST_HOST       name the device resolves to this host (TLS name)
  TINY_TEST_BIND       address of this host to listen on
  TINY_TEST_REMOTE_BIN binary on the device (default /tmp/tiny-node-test/tiny-node)

Everything on the device lives below /tmp/tiny-node-test.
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
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
BIN = os.environ.get('TINY_NODE_BIN', str(ROOT / 'build' / 'tiny-node-native'))
REMOTE = '--remote' in sys.argv
REMOTE_DIR = '/tmp/tiny-node-test'
REMOTE_BIN = os.environ.get('TINY_TEST_REMOTE_BIN', REMOTE_DIR + '/tiny-node')
WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes']

# node.event requests (host stats) received by any mock connection.
EVENTS = []


def label():
    return 'remote' if REMOTE else 'native'


# ---- WebSocket frames -----------------------------------------------------

def send_frame(conn, obj):
    """Send one unmasked server text frame with a JSON message."""
    raw = json.dumps(obj, separators=(',', ':')).encode()
    if len(raw) < 126:
        header = bytes([0x81, len(raw)])
    elif len(raw) < 65536:
        header = bytes([0x81, 126]) + struct.pack('!H', len(raw))
    else:
        header = bytes([0x81, 127]) + struct.pack('!Q', len(raw))
    conn.sendall(header + raw)


def _recv_exact(conn, size):
    data = b''
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise ConnectionError('connection closed')
        data += chunk
    return data


def recv_raw(conn):
    """Read one masked client frame: (opcode, payload)."""
    first, second = _recv_exact(conn, 2)
    size = second & 127
    if size == 126:
        size = struct.unpack('!H', _recv_exact(conn, 2))[0]
    elif size == 127:
        size = struct.unpack('!Q', _recv_exact(conn, 8))[0]
    mask = _recv_exact(conn, 4)
    data = _recv_exact(conn, size)
    return first & 15, bytes(b ^ mask[i % 4] for i, b in enumerate(data))


def recv_frame(conn):
    """Next JSON request from the node; node.event frames go to EVENTS."""
    while True:
        _, payload = recv_raw(conn)
        frame = json.loads(payload)
        if frame.get('method') != 'node.event':
            return frame
        EVENTS.append(frame['params'])


def check_host_stats():
    stats = [e['payload'] for e in EVENTS if e.get('event') == 'node.host.stats']
    assert stats, 'node did not report host stats'
    s = stats[0]
    assert isinstance(s['cpuCount'], int) and 1 <= s['cpuCount'] <= 4096, s
    if 'loadAverage' in s:
        assert len(s['loadAverage']) == 3, s
        assert all(0 <= x <= 100000 for x in s['loadAverage']), s
    assert 0 <= s['memoryFreeBytes'] <= s['memoryTotalBytes'], s
    assert 0 <= s['diskAvailableBytes'] <= s['diskTotalBytes'], s
    assert 'updatedAtMs' not in s, 'nodes must not send a timestamp'


# ---- device helpers -------------------------------------------------------

def device_shell(command):
    """Run a shell command where the node runs (remote device or locally)."""
    argv = SSH + [os.environ['TINY_TEST_SSH'], command] if REMOTE else ['sh', '-c', command]
    return subprocess.run(argv, capture_output=True, text=True, check=True).stdout


# ---- mock Gateway ---------------------------------------------------------

class Gateway:
    """TLS listener plus the node process; use as a context manager."""

    def __init__(self, node_args, seconds=15):
        self.node_args = node_args
        self.seconds = seconds
        self.name = os.environ['TINY_TEST_HOST'] if REMOTE else 'localhost'
        self.bind = os.environ['TINY_TEST_BIND'] if REMOTE else '127.0.0.1'
        self.stderr = ''

    def __enter__(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-noenc',
                        '-keyout', str(root / 'key'), '-out', str(root / 'cert'),
                        '-days', '1', '-subj', '/CN=' + self.name,
                        '-addext', 'subjectAltName=DNS:' + self.name],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(root / 'cert'), str(root / 'key'))
        self.listener = self._listen(0)
        self.port = self.listener.getsockname()[1]
        url = f'wss://{self.name}:{self.port}/'
        if REMOTE:
            self.state = REMOTE_DIR + '/state'
            device_shell(f'mkdir -p {REMOTE_DIR}; rm -rf {self.state}; mkdir -m 700 {self.state}')
            subprocess.run(['scp', '-O', '-q', '-o', 'BatchMode=yes', str(root / 'cert'),
                            os.environ['TINY_TEST_SSH'] + f':{REMOTE_DIR}/ca.crt'], check=True)
            command = (f'timeout {self.seconds} env SSL_CERT_FILE={REMOTE_DIR}/ca.crt '
                       f'{REMOTE_BIN} --url {url} --state-dir {self.state} '
                       + ' '.join(self.node_args))
            argv = SSH + [os.environ['TINY_TEST_SSH'], command]
            env = None
        else:
            self.state = str(root / 'state')
            os.mkdir(self.state, 0o700)
            argv = [BIN, '--url', url, '--state-dir', self.state, *self.node_args]
            env = dict(os.environ, SSL_CERT_FILE=str(root / 'cert'))
        self.process = subprocess.Popen(argv, env=env, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE)
        return self

    def __exit__(self, *exc):
        self.process.kill()
        self.stderr = self.process.communicate()[1].decode(errors='replace')
        self.listener.close()
        self.tmp.cleanup()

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

    def accept(self, token=None):
        """Accept one node connection, run the handshake, return a Node."""
        self.listener.settimeout(20)
        conn = self.context.wrap_socket(self.listener.accept()[0], server_side=True)
        conn.settimeout(15)
        request = b''
        while b'\r\n\r\n' not in request:
            request += conn.recv(1)
        key = [line.split(':', 1)[1].strip() for line in request.decode().split('\r\n')
               if line.lower().startswith('sec-websocket-key:')][0]
        accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        conn.sendall(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n'
                      'Connection: Upgrade\r\nSec-WebSocket-Accept: ' + accept +
                      '\r\n\r\n').encode())
        challenge = {'nonce': 'nonce-%f' % time.time(), 'ts': int(time.time() * 1000)}
        send_frame(conn, {'type': 'event', 'event': 'connect.challenge', 'payload': challenge})
        connect = recv_frame(conn)
        assert connect['method'] == 'connect', connect
        auth = {'role': 'node', 'scopes': []}
        if token:
            auth['deviceToken'] = token
        send_frame(conn, {'type': 'res', 'id': connect['id'], 'ok': True,
                          'payload': {'type': 'hello-ok', 'auth': auth}})
        return Node(conn, connect['params'], challenge)


class Node:
    """One accepted node connection with request helpers."""

    def __init__(self, conn, connect, challenge):
        self.conn = conn
        self.connect = connect
        self.challenge = challenge
        self.device_id = connect['device']['id']
        self.counter = 0

    def send(self, command, params, request_id=None):
        self.counter += 1
        request_id = request_id or f'r{self.counter}'
        send_frame(self.conn, {'type': 'event', 'event': 'node.invoke.request', 'payload': {
            'id': request_id, 'nodeId': self.device_id, 'command': command,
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
        """Call a command that answers with a payload (also ok:false ones)."""
        result = self.call(command, params)
        assert result['ok'], result
        return json.loads(result['payloadJSON'])

    def close(self):
        self.conn.close()
