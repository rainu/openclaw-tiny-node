# openclaw-tiny-node

Experimental, small OpenClaw protocol-v4 process node for ARMv7/musl OpenWrt.

**Status:** foreground prototype, not a persistent service. The stripped router
executable is **21,896 bytes** (2026-12-21 build). This excludes the four shared
libraries already present on the test router: `libssl.so.3`, `libcrypto.so.3`,
`libjson-c.so.5`, and musl `libc.so`. The earlier libc-only `hello.c` was 3,204
bytes; it is only a platform smoke test.

The client uses certificate-verified WSS, an Ed25519 device key and protocol-v4
challenge signature, a device token kept in a mode-0600 file, and advertises
`system.run.prepare`/`system.run`. It runs an argv vector without implicit
shell evaluation and returns stdout, stderr, exit code, timeout and truncation.
The state directory must already exist, be owned by the process user and have
mode 0700. `--allow-exec` explicitly opts into remote process execution. The
Gateway still gates pairing, the approved command surface and its own exec
tool policy.

It reconnects after transport loss with bounded retry backoff and the same
signed device identity and persisted token. This was verified on the router
against a mock Gateway. The node still processes one request at a time; it
intentionally **does not** support stdin, PTY, interactive cancellation,
streaming progress, or node-local allowlists. A per-command timeout kills
the process group. OpenClaw's ordinary system.run request is an argv-based,
non-interactive operation, so stdin is not required for that path. It rejects
approval-backed `system.run` requests rather than pretending to enforce an
approval snapshot; only the node's explicit local full/off mode is implemented.
Do not use it as an unattended or generally trusted production node yet.

## Build

Build and run tools in the isolated playground, not in the Gateway container.
`build-armv7.sh` needs the matching OpenWrt SDK (for musl/crt), Clang/lld 21,
ARM binutils, Python 3, compatible OpenSSL/json-c headers, and target shared
library files for symbol discovery. Pass these as `OPENWRT_SDK`,
`OPENSSL_HEADERS`, `JSON_HEADERS`, `SSL_LIB`, `CRYPTO_LIB`, and `JSON_LIB`.
The libraries themselves are **not** bundled with the executable. OpenWrt's
package ELFs omit section headers, so `link-stubs.py` builds temporary,
symbol-only link stubs with the matching SONAMEs. The stubs must never be
deployed. Verify the resulting ELF's interpreter, `NEEDED` list, and runtime
behavior on the exact target. The test build used OpenSSL 3.6 headers and ran
against OpenWrt OpenSSL 3.5.7; do not assume future ABI compatibility.

`test_mock.py` verifies TLS, challenge signature, prepare and process responses,
token persistence, reconnect, environment handling and rejection of dangerous env keys.
Locally run `python3 test_mock.py` after compiling `tiny-node-native`. For the
router test, copy only the ARM binary to `/tmp`, then run the test from the Pi
with `TINY_TEST_PI_DNS`, `TINY_TEST_PI_BIND`, and `TINY_TEST_ROUTER_SSH` set to
the appropriate local values and `python3 test_mock.py --router`. The router
test uses only `/tmp`; it does not pair with a real Gateway.

## Gateway integration still required

The ARM binary successfully reached the real Gateway over verified WSS, where
the unauthenticated attempt was rejected as expected. Actual device pairing,
command-surface approval, and an end-to-end Gateway `exec host=node` Hello
World are **not yet tested**. Such pairing grants a remote-shell capability and
leaves a persistent Gateway device record; obtain the operator's approval
before it. Do not copy tokens or private keys into Git, CLI arguments, logs,
or the model context. Do not install a router service or persistent router
configuration from this prototype.
