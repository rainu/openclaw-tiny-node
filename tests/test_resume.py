#!/usr/bin/env python3
"""Commands keep running when the Gateway connection drops; their results
are delivered after the node reconnects, both for a command that finished
while disconnected and for one that finishes after reconnecting."""
import json
import time

from gateway_mock import Gateway, Node, label


def run():
    with Gateway(['--allow-exec'], seconds=40) as gw:
        node = Node(*gw.accept())
        node.send('system.run', {'command': ['/bin/sh', '-c', 'sleep 1; echo kept']},
                  request_id='kept')
        node.send('system.run', {'command': ['/bin/sh', '-c', 'sleep 12; echo live'],
                                 'timeoutMs': 30000}, request_id='live')
        time.sleep(0.3)
        node.conn.close()  # drop while both commands run
        # Refuse reconnects until 'kept' has surely finished; the node retries
        # with backoff (1 s, then 2 s, 4 s, ...) and reconnects well before
        # 'live' ends.
        gw.refuse_connections(4)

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
    print(label() + ' commands survive reconnect and their results are delivered: PASS')


if __name__ == '__main__':
    run()
