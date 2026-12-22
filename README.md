# openclaw-tiny-node

Experimental, small OpenClaw protocol-v4 process node for ARMv7/musl OpenWrt.

**Status:** foreground prototype, not a persistent service. The stripped router
executable is **27,996 bytes** (2026-12-22 refactor build). This excludes
the four shared libraries already present on the test router: `libssl.so.3`, `libcrypto.so.3`,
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
non-interactive operation, so stdin is not required for that path.

Optional `--require-approval` advertises local `security=full, ask=always`.
It accepts a trusted Gateway's explicit approval only when the one outstanding
prepared plan matches exact argv, cwd, agent/session and environment, the local
policy snapshot is unchanged, and the executable content and cwd identity have
not drifted. The plan is single-use and expires after 30 minutes. For normal
OpenClaw `exec host=node`, only **simple whitespace-separated shell input**
can be converted to direct argv; quotes, redirection, pipelines, variables,
command chaining and other shell syntax are rejected. BusyBox is restricted to
`echo`, `printf`, `true`, `false`, `id`, and `uname` applets in this mode.
Approval modes such as forwarded auto-review or ask-fallback and full upstream
allowlist/script/interpreter binding are not implemented. This is a conservative
subset, not full parity with OpenClaw's node-host approval engine. Without this
flag the original explicit `--allow-exec` full/off mode remains available and
approval-backed requests are rejected. Do not use this as an unattended or
generally trusted production node yet.

## Source style

Readability takes priority over squeezing the C source: the size target applies
to the compiled ARM binary (under 1 MB), not to source line count. Keep the
checked-in code formatted with `clang-format` using `.clang-format`. The
`goto fail` in TLS setup is an intentional shared C cleanup path for partially
initialized resources; avoid replacing it with duplicated cleanup.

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
`test_approval.py` verifies plan binding, failed/missing grants, replay denial,
simple shell conversion, and rejection of shell operators. Locally run both
tests after compiling `tiny-node-native`. For the
router test, copy only the ARM binary to `/tmp`, then run the test from the Pi
with `TINY_TEST_PI_DNS`, `TINY_TEST_PI_BIND`, and `TINY_TEST_ROUTER_SSH` set to
the appropriate local values and `python3 test_mock.py --router` or
`python3 test_approval.py --router`. The router
test uses only `/tmp`; it does not pair with a real Gateway.

## Gateway integration status

On 2026-12-22, a temporary router process paired with the real Gateway over
verified WSS. The declared `system.run.prepare`/`system.run` surface was
approved separately. Gateway `exec host=node` executed `echo Hello World`
on the router and returned `Hello World` in full/off mode. The same check
passed again with the 27,996-byte refactor build. The test did not install a
service or alter router configuration. In `--require-approval` mode, a real Gateway exec produced a
pending per-command approval, but the tool call timed out before human
resolution; **approved live execution remains unverified**. Native and router
mock tests cover the approval path only. Pairing leaves a Gateway device record
until explicitly removed. Do not copy tokens or private keys into Git, CLI
arguments, logs, or the model context. When a short-lived bootstrap response
must be written to a temporary file, create it with mode 0600 from the start;
remove it immediately after enrollment.
