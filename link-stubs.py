#!/usr/bin/env python3
"""Create link-only ARM ELF stubs for stripped OpenWrt package libraries.

OpenWrt APK binaries omit section headers, so lld/bfd cannot consume them as
link inputs. The stubs carry only imported names and matching SONAMEs; the
router loads its installed libraries at runtime. Never ship these stubs.
"""
import os
import re
import subprocess
from pathlib import Path

obj = Path(os.environ['NODE_OBJECT'])
base = Path(os.environ['STUB_DIR'])
base.mkdir(exist_ok=True)
undefined = set(re.findall(r'^\s*U\s+(\w+)$', subprocess.check_output(['nm', '-u', str(obj)], text=True, stderr=subprocess.DEVNULL), re.M))
libs = {
    'ssl': Path(os.environ['SSL_LIB']),
    'crypto': Path(os.environ['CRYPTO_LIB']),
    'json-c': Path(os.environ['JSON_LIB']),
}
assigned = set()
for name, path in libs.items():
    symbols = set(re.findall(r'\b([A-Za-z_][A-Za-z_0-9]*)@@?\w+', subprocess.check_output(['readelf', '--use-dynamic', '-Ws', str(path)], text=True, stderr=subprocess.DEVNULL)))
    subset = sorted((undefined & symbols) - assigned)
    assigned.update(subset)
    (base / (name + '.s')).write_text(''.join(f'.globl {s}\n.type {s}, %function\n{s}: bx lr\n' for s in subset))
    print(name, len(subset))
missing = sorted(s for s in undefined if s.startswith(('SSL_', 'TLS_', 'EVP_', 'PEM_', 'RAND_', 'SHA', 'X509_', 'json_')) and s not in assigned)
if missing:
    raise SystemExit('missing symbols: ' + ', '.join(missing))
