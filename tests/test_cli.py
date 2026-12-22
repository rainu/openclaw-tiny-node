#!/usr/bin/env python3
"""Command-line contract: help, version, usage errors and local state checks.

None of these cases reach the network.
"""
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
BIN = os.environ.get('TINY_NODE_BIN', str(ROOT / 'build' / 'tiny-node-native'))
URL = 'wss://gateway.invalid/'


def run(*args):
    return subprocess.run([BIN, *args], capture_output=True, text=True,
                          timeout=10)


def expect(result, code, stream_text, where='stderr'):
    text = result.stdout if where == 'stdout' else result.stderr
    assert result.returncode == code, (result.returncode, result.stdout,
                                       result.stderr)
    assert stream_text in text, (stream_text, text)


def main():
    for flag in ('--help', '-h'):
        result = run(flag)
        expect(result, 0, 'Usage: tiny-node', 'stdout')
        for option in ('--url', '--state-dir', '--allow-exec', '--allow-files',
                       '--bootstrap-token-file', '--require-approval',
                       '--version', 'First pairing', 'Exit status'):
            assert option in result.stdout, option
    # Arguments are checked in order; --help stops parsing when reached.
    expect(run('--bogus', '--help'), 64, "unknown option '--bogus'")
    expect(run('--url', URL, '--help'), 0, 'Usage:', 'stdout')

    for flag in ('--version', '-V'):
        expect(run(flag), 0, 'tiny-node ', 'stdout')

    expect(run(), 64, 'missing required option --url')
    expect(run('--url', URL), 64, 'missing required option --state-dir')
    expect(run('--url', URL, '--state-dir', '/tmp'), 64,
           'missing capability')
    expect(run('--url', URL, '--state-dir', '/tmp', '--allow-files',
               '--require-approval'), 64, 'needs --allow-exec')
    expect(run('--url'), 64, "option '--url' requires a value")
    expect(run('--url='), 64, "option '--url' requires a value")
    expect(run('--url', URL, '--url', URL), 64, 'given more than once')
    expect(run('--token', 'secret'), 64, 'tokens are not accepted')
    expect(run('--bootstrap-token=secret'), 64, 'tokens are not accepted')
    expect(run('--frobnicate'), 64, "unknown option '--frobnicate'")

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        state = td / 'state'
        state.mkdir(mode=0o700)
        base = ['--state-dir', str(state), '--allow-exec']
        for bad in ('http://gateway/', 'wss://', 'wss://host:0/',
                    'wss://host:99999/', 'wss://host:12a/', 'wss://u@host/'):
            expect(run('--url', bad, *base), 64, 'invalid --url')
        expect(run('--url=' + URL, '--state-dir=' + str(state),
                   '--allow-exec', '--bootstrap-token-file', str(td / 'nope')),
               1, 'bootstrap token file')

        open_dir = td / 'open'
        open_dir.mkdir(mode=0o755)
        open_dir.chmod(0o755)
        expect(run('--url', URL, '--state-dir', str(open_dir), '--allow-exec'),
               1, 'mode 0700')
        expect(run('--url', URL, '--state-dir', str(td / 'missing'),
                   '--allow-exec'), 1, 'must exist')

        token_file = td / 'bootstrap'
        token_file.write_text('one-time\n')
        token_file.chmod(0o644)
        expect(run('--url', URL, *base, '--bootstrap-token-file',
                   str(token_file)), 1, 'not private')

        stored = state / 'device-token'
        stored.write_text('token')
        stored.chmod(0o644)
        expect(run('--url', URL, *base), 1, 'device-token must be')
        assert (state / 'device-key.pem').stat().st_mode & 0o777 == 0o600

    print('cli help, version, usage errors and local state checks: PASS')


if __name__ == '__main__':
    main()
