#!/usr/bin/env python3
"""--require-approval: plan binding, denial, single use, several pending
plans and rejection of shell syntax."""
import json

from gateway_mock import REMOTE, Gateway, label


def run():
    # BusyBox devices run echo as an approved applet; elsewhere /bin/echo.
    simple = '/bin/busybox echo approval-ok' if REMOTE else '/bin/echo approval-ok'
    original = {'command': ['/bin/sh', '-lc', simple], 'agentId': 'main',
                'sessionKey': 'test-session'}

    with Gateway(['--allow-exec', '--require-approval']) as gw:
        node = gw.accept()

        def prepare(params=original):
            payload = node.payload('system.run.prepare', params)
            return payload, payload['plan']

        def run_with(plan, **extra):
            params = {'command': plan['argv'], 'cwd': plan['cwd'], 'agentId': 'main',
                      'sessionKey': 'test-session', 'systemRunPlan': plan,
                      'approvalDecision': 'allow-once'}
            params.update(extra)
            return node.call('system.run', params)

        payload, plan = prepare()
        assert payload['execPolicy'] == {'security': 'full', 'ask': 'always'}, payload
        assert plan['policySnapshot']['ask'] == 'always', plan
        _, other = prepare(dict(original, sessionKey='other-session'))

        # A changed command is denied and consumes its plan.
        assert not run_with(plan, command=[plan['argv'][0], 'changed'])['ok']
        assert not run_with(plan)['ok'], 'a failed approval must consume the plan'

        # A missing grant is denied.
        _, plan = prepare()
        no_grant = run_with(plan, approvalDecision=None)
        assert not no_grant['ok'], no_grant

        # An approved plan runs exactly once.
        _, plan = prepare()
        done = run_with(plan)
        assert done['ok'], done
        output = json.loads(done['payloadJSON'])
        assert output['stdout'] == 'approval-ok\n' and output['exitCode'] == 0, output
        assert not run_with(plan)['ok'], 'approval replay must fail'

        # The other session's plan stayed pending and is independently usable.
        assert run_with(other, sessionKey='other-session')['ok']
        assert not run_with(other, sessionKey='other-session')['ok']

        # Shell operators are not converted to a direct command.
        unsafe = dict(original, command=['/bin/sh', '-lc', simple + '; /bin/busybox echo bad'])
        assert not node.call('system.run.prepare', unsafe)['ok'], 'shell operators accepted'
        node.close()
    print(label() + ' approval binding, denial, single use and several plans: PASS')


if __name__ == '__main__':
    run()
