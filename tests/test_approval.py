#!/usr/bin/env python3
"""Conservative one-shot approval path against a local WSS mock."""
import base64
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
BIN = os.environ.get("TINY_NODE_BIN", str(ROOT / "build" / "tiny-node-native"))
ROUTER_BIN = os.environ.get("TINY_TEST_ROUTER_BIN", "/tmp/nyx-tiny-node-armv7")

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
            subprocess.run(['scp','-O','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
                            str(root/'cert'),router+':/tmp/nyx-tiny-mock.crt'],check=True)
        errors = []
        def server():
            try:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(str(root/'cert'), str(root/'key'))
                conn = context.wrap_socket(listener.accept()[0], server_side=True)
                conn.settimeout(8)
                data = b''
                while b'\r\n\r\n' not in data: data += conn.recv(1)
                key = [line.split(':', 1)[1].strip() for line in data.decode().split('\r\n')
                       if line.lower().startswith('sec-websocket-key:')][0]
                accept = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
                conn.sendall(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n').encode())
                send_frame(conn, {'type':'event','event':'connect.challenge',
                                  'payload':{'nonce':'approval-test','ts':int(time.time()*1000)}})
                connect = recv_frame(conn)
                device_id = connect['params']['device']['id']
                send_frame(conn, {'type':'res','id':connect['id'],'ok':True,
                                  'payload':{'type':'hello-ok','auth':{'role':'node','scopes':[]}}})
                counter = 0
                def invoke(command, params):
                    nonlocal counter
                    counter += 1
                    send_frame(conn, {'type':'event','event':'node.invoke.request','payload':
                                      {'id':str(counter),'nodeId':device_id,'command':command,
                                       'paramsJSON':json.dumps(params)}})
                    response = recv_frame(conn)
                    assert response['method'] == 'node.invoke.result', response
                    send_frame(conn, {'type':'res','id':response['id'],'ok':True,'payload':{}})
                    return response['params']
                simple = '/bin/busybox echo approval-ok' if remote else '/bin/echo approval-ok'
                original = {'command':['/bin/sh','-lc',simple], 'agentId':'main',
                            'sessionKey':'test-session'}
                prepared = invoke('system.run.prepare', original)
                assert prepared['ok'], prepared
                second = invoke('system.run.prepare', dict(original, sessionKey='other-session'))
                assert second['ok'], 'a second pending approval must be possible'
                prepared_payload = json.loads(prepared['payloadJSON'])
                plan = prepared_payload['plan']
                assert prepared_payload['execPolicy'] == {'security':'full','ask':'always'}
                assert plan['policySnapshot']['ask'] == 'always'
                run = {'command':plan['argv'],'cwd':plan['cwd'],'agentId':'main',
                       'sessionKey':'test-session','systemRunPlan':plan,
                       'approvalDecision':'allow-once'}
                changed = dict(run, command=[plan['argv'][0], 'changed'])
                assert not invoke('system.run', changed)['ok']
                assert not invoke('system.run', run)['ok'], 'failed approval must consume pending plan'
                prepared = invoke('system.run.prepare', original)
                assert prepared['ok']
                plan = json.loads(prepared['payloadJSON'])['plan']
                run.update(command=plan['argv'], cwd=plan['cwd'], systemRunPlan=plan)
                no_grant = dict(run); no_grant.pop('approvalDecision')
                assert not invoke('system.run', no_grant)['ok']
                prepared = invoke('system.run.prepare', original)
                plan = json.loads(prepared['payloadJSON'])['plan']
                run.update(command=plan['argv'], cwd=plan['cwd'], systemRunPlan=plan)
                done = invoke('system.run', run)
                assert done['ok'], done
                output = json.loads(done['payloadJSON'])
                assert output['stdout'] == 'approval-ok\n' and output['exitCode'] == 0, output
                assert not invoke('system.run', run)['ok'], 'approval replay must fail'
                # The other session's plan is still pending and independently usable.
                other = json.loads(second['payloadJSON'])['plan']
                other_run = dict(run, command=other['argv'], cwd=other['cwd'],
                                 sessionKey='other-session', systemRunPlan=other)
                assert invoke('system.run', other_run)['ok'], 'second plan must stay valid'
                assert not invoke('system.run', other_run)['ok'], 'second plan is single-use'
                unsafe = dict(original, command=['/bin/sh','-lc',simple+'; /bin/busybox echo bad'])
                assert not invoke('system.run.prepare', unsafe)['ok'], 'shell operators must be rejected'
                conn.close()
            except BaseException as exc:
                errors.append(exc)
        thread = threading.Thread(target=server); thread.start()
        if remote:
            command=(f'mkdir -m 700 -p /tmp/nyx-tiny-mock-state; '
                     f'timeout 8 env SSL_CERT_FILE=/tmp/nyx-tiny-mock.crt '
                     f'{ROUTER_BIN} --url wss://{name}:{port}/ '
                     f'--state-dir /tmp/nyx-tiny-mock-state --allow-exec --require-approval')
            process=subprocess.run(['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
                                    router,command],capture_output=True,text=True,timeout=15)
            assert process.returncode == 124, (process.returncode,process.stderr)
        else:
            env = dict(os.environ, SSL_CERT_FILE=str(root/'cert'))
            try:
                subprocess.run([BIN,'--url',f'wss://{name}:{port}/',
                                '--state-dir',str(state),'--allow-exec','--require-approval'],
                               env=env, capture_output=True, timeout=5)
            except subprocess.TimeoutExpired:
                pass
        thread.join(timeout=3)
        if errors: raise errors[0]
        assert not thread.is_alive(), 'mock server did not finish'
        print(('router' if remote else 'native')+' approval binding, denial, execution, replay and multiple plans: PASS')

if __name__ == '__main__': run()
