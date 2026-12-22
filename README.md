# openclaw-tiny-node

A minimal [OpenClaw](https://github.com/openclaw/openclaw) node for small
Linux devices such as OpenWrt routers. It connects to an OpenClaw Gateway and
lets the Gateway run non-interactive processes on the device
(`system.run.prepare` / `system.run`), just like `exec host=node` on a full
node, in a **~33 KB** executable.

- Certificate-verified WSS, Ed25519 device identity, OpenClaw protocol v4
- Gateway pairing with a one-time bootstrap token, persisted device token
- Automatic reconnect with backoff
- argv execution without an implicit shell; stdout, stderr, exit code,
  timeout and output truncation are reported back
- Optional `--require-approval` mode with per-command Gateway approval for a
  restricted command subset

**Status:** experimental. Runs in the foreground; there is no packaged
OpenWrt service yet. See [Limitations](#limitations).

## Requirements

On the device: Linux with `libssl.so.3`, `libcrypto.so.3` (OpenSSL 3),
`libjson-c.so.5` and a CA bundle. The router build targets ARMv7 Cortex-A9
hard-float musl (OpenWrt `mvebu/cortexa9`) and links only those libraries plus
libc. It has been verified on OpenWrt 25.12.5 with OpenSSL 3.5.7.

## Usage

```
tiny-node --url URL --state-dir DIR --allow-exec [OPTIONS]
```

| Option | Meaning |
| --- | --- |
| `--url URL` | Gateway URL, `wss://HOST[:PORT][/PATH]` (required) |
| `--state-dir DIR` | Existing directory, owned by the user, mode `0700`; holds `device-key.pem` and `device-token` (required) |
| `--allow-exec` | Explicit consent that the Gateway may run processes here (required) |
| `--bootstrap-token-file FILE` | Mode-`0600` file with a one-time bootstrap token; only for first pairing or re-enrollment |
| `--require-approval` | Ask the Gateway to approve every command (restricted subset, see below) |
| `-h`, `--help` | Show all options, the pairing steps and exit codes |
| `-V`, `--version` | Show the version |

Value options also accept `--opt=VALUE`. Tokens are **never** accepted as
command-line arguments, where they would be visible in the process list.
`SSL_CERT_FILE` / `SSL_CERT_DIR` override the CA certificates.

Exit status: `0` help/version, `1` fatal local error (state dir, key or token
files), `2` the Gateway rejected the connection (not paired, token revoked),
`64` invalid command line. Network errors never end the process; it retries
with a backoff of 2, 4, … up to 32 seconds.

## First pairing

1. **Create the state directory** on the device:
   ```sh
   mkdir -m 700 /etc/tiny-node
   ```
2. **Get a bootstrap token** from the Gateway: `openclaw devices join-code`
   mints a short-lived, single-use node onboarding code that carries it.
   Write only the bootstrap token into a private file without passing it on
   a command line, e.g. `umask 077; cat > /tmp/tiny-node.bootstrap`, paste,
   then press Ctrl-D.
3. **Start the node** with the bootstrap file:
   ```sh
   tiny-node --url wss://gateway.example/ --state-dir /etc/tiny-node \
     --bootstrap-token-file /tmp/tiny-node.bootstrap --allow-exec
   ```
   On first start the node creates its Ed25519 key in the state directory and
   requests pairing.
4. **Approve on the Gateway** in two separate steps:
   - the device pairing request (`openclaw devices list`, then
     `openclaw devices approve`, or the Control UI), and
   - the node's command surface `system.run.prepare` and `system.run`
     (`openclaw nodes pending`, then `openclaw nodes approve`).

   Check with `openclaw nodes status` that the node is connected and lists
   both commands.
5. The Gateway issues a **device token**, which the node stores in
   `DIR/device-token`. **Delete the bootstrap file**; from now on start
   without `--bootstrap-token-file`.

If the device is removed on the Gateway or its token is rotated, the node
exits with status `2`. Re-enroll with a fresh bootstrap token (step 2–4); the
device key in the state directory is kept, so the device id stays the same.

## Running commands

With the node connected, the Gateway can run commands on it like on any
node, for example `exec host=node` with this node selected. Each request is
executed as an argv vector, with `cwd`, `env` (loader and interpreter hooks
such as `PATH`, `LD_*`, `PYTHONPATH` are rejected) and `timeoutMs` (default
30 min, max 60 min). stdin is `/dev/null`; on timeout the whole process group
is killed. Output is capped at 200,000 bytes in total. Requests are handled
one at a time.

The Gateway's own exec policy still applies. In the default mode the node
reports `security=full, ask=off`, i.e. it trusts the Gateway's decision.

### `--require-approval`

The node reports `ask=always` and only executes a command that the Gateway
explicitly approved for exactly the plan the node prepared:

- argv, working directory, agent/session and environment must match;
- the executable is pinned by path **and content hash**, the working
  directory by device/inode; any change in between denies the run;
- a plan is single-use, only one can be pending, and it expires after
  30 minutes or on disconnect.

To keep this binding sound, only a conservative subset is accepted: an
absolute path to a regular, non-writable, non-script executable, no shell or
interpreter (`sh`, `python`, `awk`, …), BusyBox only for `echo`, `printf`,
`true`, `false`, `id`, `uname`. Shell input from `exec` is accepted only if it
is plain whitespace-separated words; quotes, pipes, redirection, variables and
command chaining are rejected.

## Security notes

- `--allow-exec` hands remote process execution to the Gateway with the
  privileges of the node's user. Run it as a dedicated, unprivileged user where
  the device allows that.
- The state directory and token files are checked for owner and mode on every
  start; the node refuses to use them if they are too open.
- Never put tokens or the device key into Git, command lines, logs or chat.
- Pairing leaves a device record on the Gateway until it is removed there.

## Limitations

- Foreground process only; no OpenWrt package or procd service yet.
- No stdin, PTY, streaming output or interactive cancellation.
- `--require-approval` is a conservative subset of OpenClaw's node-host
  approval engine (no allowlists, auto-review or ask-fallback).
- WebSocket support is minimal: text frames only, no fragmentation, no
  proxy, no IPv6 literal in `--url`.

## Building and testing

```sh
make            # native build: build/tiny-node-native
make test       # CLI, mock Gateway and approval tests
make armv7      # router build: build/tiny-node-armv7
```

The router build needs the OpenWrt SDK and a few inputs; see
[docs/development.md](docs/development.md) for the toolchain, the source
layout and how to test on a real router.

## Verification status

On 2026-12-22 the 33,140-byte router build passed the native and router mock
tests and, paired with a real Gateway, executed `echo Hello World` on the
router via `exec host=node` in the default mode.

In `--require-approval` mode, `exec host=node` with
`/bin/busybox echo …` raised an approval request in the Control UI; after it
was approved there, the Gateway sent `approved=true`,
`approvalDecision=allow-once` with the prepared plan, and the node verified
the binding and ran the command. A live denial or expiry was not exercised;
those paths are covered by the mock tests.

The node trusts the Gateway's approval fields: it cannot tell whether a
human or a Gateway-side policy produced an `allow-once`. Keep the Gateway's
own approval policy as strict as the node requires.
