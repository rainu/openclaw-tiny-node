#!/usr/bin/env python3
"""Authenticated WSS protocol smoke test; optional temporary router run."""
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

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parent.parent
BIN = os.environ.get("TINY_NODE_BIN", str(ROOT / "build" / "tiny-node-native"))
ROUTER_BIN = os.environ.get("TINY_TEST_ROUTER_BIN", "/tmp/nyx-tiny-node-armv7")

def send_frame(conn, obj):
    raw = json.dumps(obj, separators=(',', ':')).encode()
    if len(raw) < 126:
        header = bytes([0x81, len(raw)])
    elif len(raw) < 65536:
        header = bytes([0x81, 126]) + struct.pack('!H', len(raw))
    else:
        header = bytes([0x81, 127]) + struct.pack('!Q', len(raw))
    conn.sendall(header + raw)

# node.event requests (host stats) received by the mock, in order.
EVENTS = []

def recv_frame(conn):
    """Next request from the node, recording node.event frames on the side."""
    while True:
        frame = recv_raw_frame(conn)
        if frame.get('method') != 'node.event':
            return frame
        EVENTS.append(frame['params'])

def check_host_stats(events):
    stats = [e['payload'] for e in events if e.get('event') == 'node.host.stats']
    assert stats, 'node did not report host stats'
    s = stats[0]
    assert isinstance(s['cpuCount'], int) and 1 <= s['cpuCount'] <= 4096, s
    if 'loadAverage' in s:
        assert len(s['loadAverage']) == 3 and all(0 <= x <= 100000 for x in s['loadAverage']), s
    assert 0 <= s['memoryFreeBytes'] <= s['memoryTotalBytes'], s
    assert 0 <= s['diskAvailableBytes'] <= s['diskTotalBytes'], s
    assert 'updatedAtMs' not in s, 'nodes must not send a timestamp'

def recv_raw_frame(conn):
    a, b = conn.recv(2)
    size = b & 127
    if size == 126:
        size = struct.unpack('!H', conn.recv(2))[0]
    elif size == 127:
        size = struct.unpack('!Q', conn.recv(8))[0]
    mask = conn.recv(4)
    raw = b''
    while len(raw) < size:
        raw += conn.recv(size-len(raw))
    return json.loads(bytes(c ^ mask[i % 4] for i,c in enumerate(raw)))

def run():
    remote = '--router' in sys.argv
    name = os.environ['TINY_TEST_PI_DNS'] if remote else 'localhost'
    bind = os.environ['TINY_TEST_PI_BIND'] if remote else '127.0.0.1'
    router = os.environ['TINY_TEST_ROUTER_SSH'] if remote else None
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-noenc',
                        '-keyout',str(td/'server.key'),'-out',str(td/'server.crt'),
                        '-days','1','-subj','/CN='+name,'-addext','subjectAltName=DNS:'+name],
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        state=td/'state'; state.mkdir(mode=0o700)
        listener=socket.socket();listener.bind((bind,0));listener.listen(1)
        port=listener.getsockname()[1]
        if remote:
            subprocess.run(['scp','-O','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
                            str(td/'server.crt'),router+':/tmp/nyx-tiny-mock.crt'],check=True)
        errors=[]
        def server():
            try:
                ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(str(td/'server.crt'),str(td/'server.key'))
                conn=ctx.wrap_socket(listener.accept()[0],server_side=True)
                conn.settimeout(8)
                data=b''
                while b'\r\n\r\n' not in data: data+=conn.recv(1)
                key=[x.split(':',1)[1].strip() for x in data.decode().split('\r\n') if x.lower().startswith('sec-websocket-key:')][0]
                accept=base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
                conn.sendall(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n').encode())
                nonce='mock-unique-nonce';ts=int(time.time()*1000)
                send_frame(conn,{'type':'event','event':'connect.challenge','payload':{'nonce':nonce,'ts':ts}})
                req=recv_frame(conn)
                assert req['method']=='connect'
                p=req['params'];d=p['device'];raw=base64.urlsafe_b64decode(d['publicKey']+'==')
                assert hashlib.sha256(raw).hexdigest()==d['id']
                auth=p.get('auth',{}).get('token','')
                signed='|'.join(['v3',d['id'],p['client']['id'],p['client']['mode'],p['role'],'',str(ts),auth,nonce,p['client']['platform'],p['client']['deviceFamily']])
                Ed25519PublicKey.from_public_bytes(raw).verify(base64.urlsafe_b64decode(d['signature']+'=='),signed.encode())
                assert p['commands']==['system.run.prepare','system.run']
                assert p['caps']==['system']
                assert p['client']['deviceFamily']=='linux'
                send_frame(conn,{'type':'res','id':req['id'],'ok':True,'payload':{'type':'hello-ok','auth':{'role':'node','scopes':[],'deviceToken':'mock-token'}}})
                prepare={'type':'event','event':'node.invoke.request','payload':{'id':'prep','nodeId':d['id'],'command':'system.run.prepare','paramsJSON':json.dumps({'command':['/bin/echo','hello world']})}}
                send_frame(conn,prepare)
                result=recv_frame(conn);assert result['method']=='node.invoke.result' and result['params']['ok']
                plan=json.loads(result['params']['payloadJSON'])['plan']
                assert plan['commandText']=='/bin/echo "hello world"',plan
                send_frame(conn,{'type':'res','id':result['id'],'ok':True,'payload':{}})
                request={'type':'event','event':'node.invoke.request','payload':{'id':'one','nodeId':d['id'],'command':'system.run','paramsJSON':json.dumps({'command':['/bin/sh','-c','printf hello; printf warning >&2; exit 7'],'timeoutMs':3000})}}
                send_frame(conn,request)
                result=recv_frame(conn);assert result['method']=='node.invoke.result'
                response=result['params'];assert response['ok']
                output=json.loads(response['payloadJSON'])
                assert output['stdout']=='hello' and output['stderr']=='warning' and output['exitCode']==7 and not output['success'],output
                send_frame(conn,{'type':'res','id':result['id'],'ok':True,'payload':{}})
                run_env={'type':'event','event':'node.invoke.request','payload':{'id':'env','nodeId':d['id'],'command':'system.run','paramsJSON':json.dumps({'command':['/bin/sh','-c','printf %s "$TINY_TEST"'],'env':{'TINY_TEST':'env-ok'}})}}
                send_frame(conn,run_env)
                result=recv_frame(conn);output=json.loads(result['params']['payloadJSON'])
                assert output['stdout']=='env-ok' and output['exitCode']==0,output
                send_frame(conn,{'type':'res','id':result['id'],'ok':True,'payload':{}})
                # The child must not inherit the Gateway socket, must read EOF on
                # stdin and must see the default SIGPIPE disposition.
                probe='cat; for f in /proc/$$/fd/*; do readlink "$f"; done; grep SigIgn /proc/self/status'
                send_frame(conn,{'type':'event','event':'node.invoke.request','payload':{'id':'isolation','nodeId':d['id'],'command':'system.run','paramsJSON':json.dumps({'command':['/bin/sh','-c',probe],'timeoutMs':5000})}})
                result=recv_frame(conn);output=json.loads(result['params']['payloadJSON'])
                assert output['exitCode']==0 and not output['timedOut'],output
                assert 'socket:' not in output['stdout'],output['stdout']
                ignored=int(output['stdout'].split('SigIgn:')[1].split()[0],16)
                assert not ignored & (1<<12),'SIGPIPE must not be ignored in the child'
                send_frame(conn,{'type':'res','id':result['id'],'ok':True,'payload':{}})
                rejected={'type':'event','event':'node.invoke.request','payload':{'id':'bad','nodeId':d['id'],'command':'system.run','paramsJSON':json.dumps({'command':['/bin/true'],'env':{'LD_PRELOAD':'/tmp/evil.so'}})}}
                send_frame(conn,rejected)
                result=recv_frame(conn);assert not result['params']['ok'] and result['params']['error']['code']=='INVALID_REQUEST',result
                send_frame(conn,{'type':'res','id':result['id'],'ok':True,'payload':{}})
                conn.close()
                if True:
                    again=ctx.wrap_socket(listener.accept()[0],server_side=True)
                    again.settimeout(8)
                    data=b''
                    while b'\r\n\r\n' not in data: data+=again.recv(1)
                    key=[x.split(':',1)[1].strip() for x in data.decode().split('\r\n') if x.lower().startswith('sec-websocket-key:')][0]
                    accept=base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
                    again.sendall(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+'\r\n\r\n').encode())
                    nonce='second-nonce';ts=int(time.time()*1000)
                    send_frame(again,{'type':'event','event':'connect.challenge','payload':{'nonce':nonce,'ts':ts}})
                    reconnected=recv_frame(again)
                    assert reconnected['method']=='connect'
                    p2=reconnected['params'];d2=p2['device']
                    assert d2['id']==d['id'] and p2['auth']['token']=='mock-token'
                    signed='|'.join(['v3',d2['id'],p2['client']['id'],p2['client']['mode'],p2['role'],'',str(ts),'mock-token',nonce,p2['client']['platform'],p2['client']['deviceFamily']])
                    Ed25519PublicKey.from_public_bytes(raw).verify(base64.urlsafe_b64decode(d2['signature']+'=='),signed.encode())
                    send_frame(again,{'type':'res','id':reconnected['id'],'ok':True,'payload':{'type':'hello-ok','auth':{'role':'node','scopes':[],'deviceToken':'mock-token'}}})
                    again.close()
                check_host_stats(EVENTS)
                print(('router' if remote else 'native')+' mock WSS signature, stdout/stderr/exit'+' reconnect and host stats'+': PASS')
            except BaseException as e: errors.append(e)
        thread=threading.Thread(target=server);thread.start()
        if remote:
            command=f'mkdir -m 700 -p /tmp/nyx-tiny-mock-state; timeout 8 env SSL_CERT_FILE=/tmp/nyx-tiny-mock.crt {ROUTER_BIN} --url wss://{name}:{port}/ --state-dir /tmp/nyx-tiny-mock-state --allow-exec'
            p=subprocess.run(['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
                              router,command],capture_output=True,text=True,timeout=15)
        else:
            env=dict(os.environ,SSL_CERT_FILE=str(td/'server.crt'))
            try:
                p=subprocess.run([BIN,'--url',f'wss://{name}:{port}/','--state-dir',str(state),'--allow-exec'],env=env,capture_output=True,text=True,timeout=5)
            except subprocess.TimeoutExpired as e:
                p=e
        thread.join(timeout=3)
        if errors: raise errors[0]
        if remote:
            check=subprocess.run(['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
                                  router,'test "$(cat /tmp/nyx-tiny-mock-state/device-token)" = mock-token && ls -l /tmp/nyx-tiny-mock-state/device-key.pem | grep -q "^-rw-------"'],capture_output=True,text=True)
            assert check.returncode==0,check.stderr
        else:
            assert (state/'device-token').read_text()=='mock-token'
            assert ((state/'device-key.pem').stat().st_mode & 0o777)==0o600
        if not remote:
            assert isinstance(p,subprocess.TimeoutExpired),p
        else:
            assert p.returncode==124 and 'WebSocket disconnected; reconnecting' in p.stderr,(p.returncode,p.stderr)

if __name__=='__main__': run()
