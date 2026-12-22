#!/usr/bin/env python3
"""Concurrent system.run, responsiveness during long commands, job limit."""
import json
import time

from gateway_mock import Gateway, label, recv_raw

MAX_JOBS = 8


def start(node, request_id, script):
    node.send('system.run', {'command': ['/bin/sh', '-c', script], 'timeoutMs': 20000},
              request_id=request_id)


def run():
    with Gateway(['--allow-exec'], seconds=20) as gw:
        node = gw.accept()

        # 1. A slow command must not delay a fast one.
        began = time.monotonic()
        start(node, 'slow', 'sleep 3; echo slow')
        start(node, 'fast', 'echo fast')
        first = node.result()
        assert first['id'] == 'fast' and time.monotonic() - began < 2, first
        assert json.loads(first['payloadJSON'])['stdout'] == 'fast\n'

        # 2. The connection answers a ping while the slow command runs.
        node.conn.sendall(bytes([0x89, 4]) + b'ping')
        opcode, payload = recv_raw(node.conn)
        assert opcode == 0xA and payload == b'ping', (opcode, payload)
        assert time.monotonic() - began < 2, 'pong delayed by a running command'

        second = node.result()
        assert second['id'] == 'slow', second
        assert json.loads(second['payloadJSON'])['stdout'] == 'slow\n'
        assert time.monotonic() - began < 6, 'commands did not overlap'

        # 3. At most MAX_JOBS commands run; the next one is rejected at once.
        for i in range(MAX_JOBS):
            start(node, f'job{i}', 'sleep 2')
        start(node, 'extra', 'true')
        rejected = node.result()
        assert rejected['id'] == 'extra' and not rejected['ok'], rejected
        assert 'too many' in rejected['error']['message'], rejected
        done = {node.result()['id'] for _ in range(MAX_JOBS)}
        assert done == {f'job{i}' for i in range(MAX_JOBS)}, done
        node.close()
    print(label() + ' parallel commands, ping during a run and job limit: PASS')


if __name__ == '__main__':
    run()
