#!/usr/bin/env python3
"""Commands keep running when the Gateway connection drops; their results
are delivered after the node reconnects, both for a command that finished
while disconnected and for one that finishes after reconnecting."""
import json
import time

from gateway_mock import Gateway, Node, label

HALF_SECOND = 'sleep 0.5 2>/dev/null || usleep 500000'


def run():
    with Gateway(['--allow-exec'], seconds=25) as gw:
        node = Node(*gw.accept())
        node.send('system.run', {'command': ['/bin/sh', '-c', HALF_SECOND + '; echo kept']},
                  request_id='kept')
        node.send('system.run', {'command': ['/bin/sh', '-c', 'sleep 3; echo live'],
                                 'timeoutMs': 20000}, request_id='live')
        time.sleep(0.2)
        node.conn.close()  # drop while both commands run
        # Reconnect only after 'kept' finished, while 'live' still runs.
        time.sleep(2)

        again = Node(*gw.accept())
        assert again.device_id == node.device_id
        results = {}
        for _ in range(2):
            r = again.result()
            assert r['ok'], r
            results[r['id']] = json.loads(r['payloadJSON'])
        assert results['kept']['stdout'] == 'kept\n', results
        assert results['live']['stdout'] == 'live\n', results
        assert all(r['exitCode'] == 0 and not r['timedOut'] for r in results.values())
        again.conn.close()
    assert 'command kept finished while disconnected; result kept' in gw.stderr, gw.stderr
    assert 'killed' not in gw.stderr, gw.stderr
    print(label() + ' commands survive reconnect and their results are delivered: PASS')


if __name__ == '__main__':
    run()
