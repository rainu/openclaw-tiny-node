# Development

## Source layout

```
src/
  main.c        command line → state checks → connect/serve/reconnect;
                the poll() event loop over socket and command pipes
  cli.c/.h      option parsing, --help/--version text
  config.h      limits, timeouts, protocol constants, exit codes
  transport.c/.h  TLS (verified, SNI, hostname check) + minimal WebSocket
  protocol.c/.h   Gateway request frames, signed connect handshake
  identity.c/.h   Ed25519 device key, device id, device token persistence
  invoke.c/.h     node.invoke.request dispatch, result frames
  exec.c/.h       argv/env validation, job table of parallel commands,
                  output capture, timeouts
  approval.c/.h   --require-approval: table of pinned prepared plans
  files.c/.h      file.fetch / file.write / dir.list / file.stat with the
                  Gateway's preflight path and identity binding
  hoststats.c/.h  node.host.stats snapshot from /proc and statvfs
  util.c/.h       private files, base64url, json-c helpers, allocation
  log.c/.h        stderr diagnostics, die()
scripts/
  build-armv7.sh  OpenWrt ARMv7 cross build
  link-stubs.py   symbol-only link stubs for stripped OpenWrt libraries
.github/workflows/ci.yml  native build, format check and tests
openwrt/
  tiny-node.init    procd service
  tiny-node.config  UCI template
tests/
  gateway_mock.py shared mock Gateway (TLS, WebSocket, handshake, helpers)
  test_cli.py     command-line contract and local state checks
  test_mock.py    signed handshake, run results, isolation, host stats,
                  token persistence, reconnect
  test_approval.py  approval binding, denial, replay, shell rejection,
                  several pending plans
  test_parallel.py  concurrent commands, ping during a run, job limit
  test_files.py   file commands: preflight + bound write/fetch, overwrite,
                  swap detection, symlinks, listing, stat, gating
  test_resume.py  commands outlive a dropped connection; results are
                  delivered after reconnecting
tools/
  platform-smoke.c  libc-only hello world for a new target
```

Each module keeps its state private (`static`) and exposes a small API in
its header. Keep the code formatted with `make format` (`.clang-format`,
LLVM style). Readability wins over source size: the size goal applies to the
stripped router binary (well under 1 MB), not to line count. The `goto fail`
in `transport_connect` is the intended shared cleanup path.

The node is single-threaded. `main.c` polls the Gateway socket and the
output pipes of all running commands; `transport_recv()` reads exactly one
frame per call so a ping never blocks the loop. Pipes are created
close-on-exec so a command never inherits another command's pipes or the
Gateway socket. A partially received WebSocket frame is read to its end
with blocking reads; the Gateway sends whole frames, so this does not stall
the loop in practice. Connect and handshake are bounded to 10 s, stalled
mid-frame I/O to 60 s (`config.h`).

Commands are not tied to a connection. A job that finishes while
disconnected keeps its result until `exec_flush()` sends it after the next
`hello-ok`; reconnect waits (`idle()` in `main.c`) keep servicing jobs.

On 32-bit ARM, avoid operations that need libgcc runtime helpers (64-bit
shifts by a variable, `int64_t` to `double`); `build-armv7.sh` fails if the
binary needs any library besides libssl, libcrypto, libjson-c and libc.

For a sanitizer run, build with
`cc -fsanitize=address,undefined -std=c11 -I/usr/include/json-c src/*.c
-lssl -lcrypto -ljson-c` and point `TINY_NODE_BIN` at the result.

## Native build and tests

Needs a C11 compiler, `pkg-config`, OpenSSL 3 and json-c development files,
`clang-format`, Python 3 with `cryptography`, and the `openssl` CLI (the
tests create a throwaway certificate).

```sh
make WERROR=-Werror   # build/tiny-node-native
make format-check
make test
```

The tests use `TINY_NODE_BIN` (default `build/tiny-node-native`). They
start a local TLS mock Gateway; nothing contacts a real Gateway.

## Router build (OpenWrt ARMv7)

`make armv7` runs `scripts/build-armv7.sh`, which needs:

| Variable | Content |
| --- | --- |
| `OPENWRT_SDK` | Unpacked OpenWrt SDK matching the target (for musl, crt files and libgcc), e.g. `openwrt-sdk-25.12.5-mvebu-cortexa9_gcc-14.3.0_musl_eabi.Linux-x86_64` |
| `OPENSSL_HEADERS` | Directory containing `openssl/*.h` **for a 32-bit ARM target** (`configuration.h` must define `THIRTY_TWO_BIT`), e.g. Debian `libssl-dev` headers plus `libssl-dev:armhf`'s `configuration.h` |
| `JSON_HEADERS` | Directory containing `json-c/*.h` only (do not point at `/usr/include`, which would mix host libc headers into the musl build) |
| `SSL_LIB`, `CRYPTO_LIB`, `JSON_LIB` | `libssl.so.3`, `libcrypto.so.3`, `libjson-c.so.5` copied from the target device |

Tools: Clang and lld 21 (`CLANG=` to override), ARM binutils
(`STRIP=`, default `arm-linux-gnueabihf-strip`), Python 3. Set
`TINY_NODE_VERSION` to stamp a version.

Why link stubs: OpenWrt's package libraries have no section headers, so
linkers cannot use them directly. `link-stubs.py` collects the symbols the
program imports, checks that the target libraries export them, and emits
empty ARM stubs with the right SONAMEs. Only the link uses them; at runtime
the router loads its own libraries. **Never deploy the stubs.**

The script prints `file`, the `NEEDED` list and the size. Expect exactly
`libssl.so.3`, `libcrypto.so.3`, `libjson-c.so.5` and `libc.so`. A new entry
such as `libgcc_s.so.1` means a compiler runtime helper slipped in (for
example a variable 64-bit shift); avoid it rather than adding a dependency.

OpenSSL headers newer than the router's library are fine as long as only
long-standing 3.x APIs are used (3.6 headers have been used against 3.5 on
the router). Re-check after any OpenSSL major update.

## Testing on a device

The tests can run the binary on a device over SSH instead of natively. Copy
the binary to `/tmp/tiny-node-test/tiny-node` on the device (or set
`TINY_TEST_REMOTE_BIN`). From a host the device can reach, run:

```sh
export TINY_TEST_SSH=root@router.lan   # SSH target of the device
export TINY_TEST_HOST=host.lan         # name the device resolves to this host
export TINY_TEST_BIND=192.0.2.10       # address of this host to listen on
for t in mock approval parallel files resume; do
  python3 tests/test_$t.py --remote
done
```

The tests copy a throwaway certificate to the device, start the binary there
for a few seconds against the mock Gateway on this host and use only
`/tmp/tiny-node-test` on the device. They never pair with a real Gateway.
BusyBox devices need `timeout` and `scp` support in Dropbear (`scp -O`).

For an end-to-end check, pair a temporary instance with a real Gateway (see
the README), run `echo Hello World` through `exec host=node`, then stop the
process. Never copy tokens or the device key into Git, logs, or chat.
