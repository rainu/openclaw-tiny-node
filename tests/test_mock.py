#!/usr/bin/env python3
"""Protocol basics against the mock Gateway: signed handshake, process
results, environment rules, child isolation, host stats, token persistence
and reconnect with the stored device token."""
import base64
import hashlib
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from gateway_mock import Gateway, check_host_stats, device_shell, label


def b64url(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def verify_connect(node, token):
    """Check device id, declared surface and the v3 challenge signature."""
    params = node.connect
    device = params['device']
    raw_key = b64url(device['publicKey'])
    assert hashlib.sha256(raw_key).hexdigest() == device['id']
    assert params['client']['deviceFamily'] == 'linux'
    assert params['caps'] == ['system']
    assert params['commands'] == ['system.run.prepare', 'system.run']
    assert params['auth'].get('token', '') == token, params['auth']
    signed = '|'.join(['v3', device['id'], params['client']['id'], params['client']['mode'],
                       params['role'], '', str(node.challenge['ts']), token,
                       node.challenge['nonce'], params['client']['platform'],
                       params['client']['deviceFamily']])
    Ed25519PublicKey.from_public_bytes(raw_key).verify(b64url(device['signature']),
                                                       signed.encode())


def run_output(node, params):
    result = node.call('system.run', params)
    assert result['ok'], result
    return json.loads(result['payloadJSON'])


def run():
    with Gateway(['--allow-exec']) as gw:
        node = gw.accept(token='mock-token')
        verify_connect(node, '')

        plan = node.payload('system.run.prepare', {'command': ['/bin/echo', 'hello world']})['plan']
        assert plan['commandText'] == '/bin/echo "hello world"', plan

        out = run_output(node, {'command': ['/bin/sh', '-c',
                                            'printf hello; printf warning >&2; exit 7'],
                                'timeoutMs': 3000})
        assert out['stdout'] == 'hello' and out['stderr'] == 'warning', out
        assert out['exitCode'] == 7 and not out['success'], out

        out = run_output(node, {'command': ['/bin/sh', '-c', 'printf %s "$TINY_TEST"'],
                                'env': {'TINY_TEST': 'env-ok'}})
        assert out['stdout'] == 'env-ok' and out['exitCode'] == 0, out

        # Children read EOF on stdin, keep the default SIGPIPE disposition and
        # do not inherit the Gateway socket.
        probe = ('cat; for f in /proc/$$/fd/*; do readlink "$f"; done; '
                 'grep SigIgn /proc/self/status')
        out = run_output(node, {'command': ['/bin/sh', '-c', probe], 'timeoutMs': 5000})
        assert out['exitCode'] == 0 and not out['timedOut'], out
        assert 'socket:' not in out['stdout'], out['stdout']
        ignored = int(out['stdout'].split('SigIgn:')[1].split()[0], 16)
        assert not ignored & (1 << 12), 'SIGPIPE must not be ignored in the child'

        rejected = node.call('system.run', {'command': ['/bin/true'],
                                            'env': {'LD_PRELOAD': '/tmp/evil.so'}})
        assert not rejected['ok'] and rejected['error']['code'] == 'INVALID_REQUEST', rejected
        node.close()

        # Reconnect with the same identity and the stored device token.
        again = gw.accept(token='mock-token')
        assert again.device_id == node.device_id
        verify_connect(again, 'mock-token')
        again.close()

        check_host_stats()
        assert device_shell(f'cat {gw.state}/device-token') == 'mock-token'
        mode = device_shell(f'ls -l {gw.state}/device-key.pem').split()[0]
        assert mode == '-rw-------', mode
    print(label() + ' handshake, process results, isolation, host stats and reconnect: PASS')


if __name__ == '__main__':
    run()
