#!/usr/bin/env python3
"""Create link-only ARM ELF stubs for stripped OpenWrt package libraries.

Usage: link-stubs.py STUB_DIR OBJECT...

OpenWrt APK binaries omit section headers, so lld/bfd cannot consume them as
link inputs. The stubs carry only the imported names and are linked with the
matching SONAMEs; the router loads its installed libraries at runtime.
Never ship these stubs. Library paths come from SSL_LIB, CRYPTO_LIB and
JSON_LIB.
"""
import os
import re
import subprocess
import sys
from pathlib import Path


def undefined_symbols(objects):
    """Symbols the objects import from outside the program itself."""
    undefined = subprocess.check_output(['nm', '-u', *objects], text=True,
                                        stderr=subprocess.DEVNULL)
    defined = subprocess.check_output(['nm', '--defined-only', *objects],
                                      text=True, stderr=subprocess.DEVNULL)
    own = set(re.findall(r'^\S+\s+[A-Za-z]\s+(\w+)$', defined, re.M))
    return set(re.findall(r'^\s*U\s+(\w+)$', undefined, re.M)) - own


def exported_symbols(library):
    out = subprocess.check_output(['readelf', '--use-dynamic', '-Ws',
                                   str(library)], text=True,
                                  stderr=subprocess.DEVNULL)
    return set(re.findall(r'\b([A-Za-z_][A-Za-z_0-9]*)@@?\w+', out))


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    stub_dir = Path(sys.argv[1])
    stub_dir.mkdir(parents=True, exist_ok=True)
    wanted = undefined_symbols(sys.argv[2:])
    libs = {
        'ssl': Path(os.environ['SSL_LIB']),
        'crypto': Path(os.environ['CRYPTO_LIB']),
        'json-c': Path(os.environ['JSON_LIB']),
    }
    assigned = set()
    for name, path in libs.items():
        subset = sorted((wanted & exported_symbols(path)) - assigned)
        assigned.update(subset)
        (stub_dir / (name + '.s')).write_text(''.join(
            f'.globl {s}\n.type {s}, %function\n{s}: bx lr\n' for s in subset))
        print(f'{name}: {len(subset)} symbols')
    prefixes = ('SSL_', 'TLS_', 'EVP_', 'PEM_', 'RAND_', 'SHA', 'X509_',
                'ERR_', 'OPENSSL_', 'json_')
    missing = sorted(s for s in wanted
                     if s.startswith(prefixes) and s not in assigned)
    if missing:
        raise SystemExit('missing symbols: ' + ', '.join(missing))


if __name__ == '__main__':
    main()
