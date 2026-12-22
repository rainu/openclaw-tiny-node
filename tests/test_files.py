#!/usr/bin/env python3
"""File transfer commands: Gateway preflight + bound write/fetch, dir.list,
file.stat, overwrite, symlink and identity checks, capability gating."""
import base64
import hashlib
import json
import os
import random

from gateway_mock import Gateway, Node, remote_shell, label

FILE_COMMANDS = ['file.fetch', 'file.write', 'dir.list', 'file.stat']


def b64(data):
    return base64.b64encode(data).decode()


def preflight_then(node, command, params):
    """Gateway flow: preflight, then the real call bound to its result."""
    pre = node.payload(command, dict(params, preflightOnly=True))
    assert pre['ok'], pre
    real = dict(params, expectedCanonicalPath=pre['path'], expectedBinding=pre['binding'])
    return pre, node.payload(command, real)


def run():
    base = '/tmp/nyx-tiny-files-test-%d' % random.randrange(10**9)
    remote_shell(f'rm -rf {base}; mkdir -p {base}/real; ln -s {base}/real {base}/link')
    try:
        with Gateway(['--allow-files']) as gw:
            node = Node(*gw.accept())
            assert node.connect['caps'] == ['file'], node.connect['caps']
            assert node.connect['commands'] == FILE_COMMANDS, node.connect['commands']

            # Exec is not offered without --allow-exec.
            denied = node.call('system.run', {'command': ['/bin/true']})
            assert not denied['ok'] and 'unsupported' in denied['error']['message'], denied

            # New file in missing directories, bound to the preflight anchor.
            data = bytes(range(256)) * 300 + b'end'
            target = f'{base}/real/new/sub/blob.bin'
            params = {'path': target, 'contentBase64': b64(data), 'createParents': True}
            pre, wrote = preflight_then(node, 'file.write', params)
            assert pre['binding']['kind'] == 'write' and pre['binding']['anchorPath'] == f'{base}/real', pre
            assert 'targetDevice' not in pre['binding'] and not pre['overwritten'], pre
            assert wrote['ok'] and wrote['path'] == target and wrote['size'] == len(data), wrote
            assert wrote['sha256'] == hashlib.sha256(data).hexdigest()
            assert wrote['binding']['kind'] == 'existing'

            # Fetch it back.
            pre, got = preflight_then(node, 'file.fetch', {'path': target})
            assert pre['preflightOnly'] and pre['base64'] == '' and pre['size'] == len(data), pre
            assert base64.b64decode(got['base64']) == data, 'content differs'
            assert got['sha256'] == hashlib.sha256(data).hexdigest()
            assert got['mimeType'] == 'application/octet-stream', got['mimeType']

            # Existing file: refuse without overwrite; overwrite keeps the inode.
            again = node.payload('file.write', {'path': target, 'contentBase64': b64(b'x')})
            assert again['code'] == 'EXISTS_NO_OVERWRITE', again
            text = 'hello from the gateway\n'.encode()
            pre, over = preflight_then(node, 'file.write', {'path': target, 'overwrite': True,
                                                             'contentBase64': b64(text)})
            assert pre['overwritten'] and pre['binding']['targetInode'] == wrote['binding']['inode'], pre
            assert over['overwritten'] and over['binding']['inode'] == wrote['binding']['inode'], over
            got = node.payload('file.fetch', {'path': target})
            assert base64.b64decode(got['base64']) == text and got['mimeType'] == 'text/plain', got

            # A file replaced after the preflight is rejected.
            pre = node.payload('file.write', {'path': target, 'overwrite': True,
                                              'contentBase64': b64(b'late'), 'preflightOnly': True})
            # Keep the old inode alive so the replacement cannot reuse it.
            remote_shell(f'ln {target} {target}.keep; printf other > {target}.new; '
                         f'mv {target}.new {target}; rm {target}.keep')
            late = node.payload('file.write', {'path': target, 'overwrite': True,
                                               'contentBase64': b64(b'late'),
                                               'expectedCanonicalPath': pre['path'],
                                               'expectedBinding': pre['binding']})
            assert late['code'] == 'CANONICAL_PATH_CHANGED', late
            assert remote_shell(f'cat {target}') == 'other'

            # Integrity, base64 and parent checks.
            bad = node.payload('file.write', {'path': f'{base}/real/x', 'contentBase64': b64(b'abc'),
                                              'expectedSha256': '0' * 64})
            assert bad['code'] == 'INTEGRITY_FAILURE', bad
            bad = node.payload('file.write', {'path': f'{base}/real/x', 'contentBase64': 'a$=='})
            assert bad['code'] == 'INVALID_BASE64', bad
            bad = node.payload('file.write', {'path': f'{base}/real/no/x', 'contentBase64': ''})
            assert bad['code'] == 'PARENT_NOT_FOUND', bad
            bad = node.payload('file.fetch', {'path': 'relative'})
            assert bad['code'] == 'INVALID_PATH', bad

            # Symlinks are rejected unless followSymlinks is set.
            via_link = node.payload('file.fetch', {'path': f'{base}/link/new/sub/blob.bin'})
            assert via_link['code'] == 'SYMLINK_REDIRECT' and via_link['canonicalPath'] == target, via_link
            followed = node.payload('file.fetch', {'path': f'{base}/link/new/sub/blob.bin',
                                                   'followSymlinks': True})
            assert followed['ok'] and followed['path'] == target, followed
            link_write = node.payload('file.write', {'path': f'{base}/link/y', 'contentBase64': ''})
            assert link_write['code'] == 'SYMLINK_REDIRECT', link_write

            # dir.list with paging, file.stat.
            for i in range(5):
                node.payload('file.write', {'path': f'{base}/real/f{i}.txt', 'contentBase64': b64(b'%d' % i)})
            pre, page = preflight_then(node, 'dir.list', {'path': f'{base}/real', 'maxEntries': 3})
            assert pre['preflight'] and pre['entries'] == [], pre
            names = [e['name'] for e in page['entries']]
            assert names == ['f0.txt', 'f1.txt', 'f2.txt'] and page['truncated'], page
            assert page['entries'][0]['mimeType'] == 'text/plain' and page['entries'][0]['size'] == 1
            rest = node.payload('dir.list', {'path': f'{base}/real', 'maxEntries': 3,
                                             'pageToken': page['nextPageToken']})
            assert [e['name'] for e in rest['entries']] == ['f3.txt', 'f4.txt', 'new'], rest
            assert rest['entries'][2]['isDir'] and not rest['truncated'], rest
            not_dir = node.payload('dir.list', {'path': target})
            assert not_dir['code'] == 'IS_FILE', not_dir
            stat = node.payload('file.stat', {'path': f'{base}/real/new'})
            assert stat['type'] == 'directory' and stat['binding']['kind'] == 'existing', stat
            stat = node.payload('file.stat', {'path': target})
            assert stat['type'] == 'file' and stat['size'] == 5, stat
            missing = node.payload('file.stat', {'path': f'{base}/real/missing'})
            assert missing['code'] == 'NOT_FOUND', missing
            node.conn.close()

        # Without --allow-files the file commands are not offered.
        with Gateway(['--allow-exec']) as gw:
            node = Node(*gw.accept())
            assert node.connect['commands'] == ['system.run.prepare', 'system.run'], node.connect
            refused = node.call('file.fetch', {'path': '/etc/hostname'})
            assert not refused['ok'] and 'unsupported' in refused['error']['message'], refused
            node.conn.close()
    finally:
        remote_shell(f'rm -rf {base}')
    print(label() + ' file transfer preflight, bound write/fetch, listing and gating: PASS')


if __name__ == '__main__':
    run()
