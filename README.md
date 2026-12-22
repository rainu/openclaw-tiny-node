# openclaw-tiny-node

A minimal [OpenClaw](https://github.com/openclaw/openclaw) node for small
Linux devices such as OpenWrt routers. It connects to an OpenClaw Gateway and
lets the Gateway run non-interactive processes on the device
(`system.run.prepare` / `system.run`) and move files to and from it
(`file.fetch`, `file.write`, `dir.list`, `file.stat`), like a full node, in a
**~53 KB** executable.

- Certificate-verified WSS, Ed25519 device identity, OpenClaw protocol v4
- Gateway pairing with a one-time bootstrap token, persisted device token
- Automatic reconnect with backoff
- argv execution without an implicit shell; stdout, stderr, exit code,
  timeout and output truncation are reported back
- Up to 8 commands run in parallel; the connection stays responsive while
  they run, and commands keep running across reconnects
- File transfer compatible with OpenClaw's File Transfer plugin (`file_fetch`,
  `file_write`, `dir_list`), including node-to-node copies via the Gateway
- Host stats (CPU count, load, memory, disk) for the Control UI node meters
- Optional `--require-approval` mode with per-command Gateway approval for a
  restricted command subset

**Status:** experimental. Runs in the foreground or as a procd service (see
[Running as an OpenWrt service](#running-as-an-openwrt-service)). See
[Limitations](#limitations).

## Requirements

On the device: Linux with `libssl.so.3`, `libcrypto.so.3` (OpenSSL 3),
`libjson-c.so.5` and a CA bundle. The router build targets ARMv7 Cortex-A9
hard-float musl (OpenWrt `mvebu/cortexa9`) and links only those libraries plus
libc. It has been verified on OpenWrt 25.12.5 with OpenSSL 3.5.7.

## Usage

```
tiny-node --url URL --state-dir DIR (--allow-exec | --allow-files)... [OPTIONS]
```

| Option | Meaning |
| --- | --- |
| `--url URL` | Gateway URL, `wss://HOST[:PORT][/PATH]` (required) |
| `--state-dir DIR` | Existing directory, owned by the user, mode `0700`; holds `device-key.pem` and `device-token` (required) |
| `--allow-exec` | Explicit consent that the Gateway may run processes here |
| `--allow-files` | Explicit consent that the Gateway may read, list and write files here (within its file policy) |
| `--bootstrap-token-file FILE` | Mode-`0600` file with a one-time bootstrap token; only for first pairing or re-enrollment |
| `--require-approval` | Ask the Gateway to approve every command (restricted subset, see below) |
| `-h`, `--help` | Show all options, the pairing steps and exit codes |
| `-V`, `--version` | Show the version |

At least one of `--allow-exec` and `--allow-files` is required; the node
declares only the commands they enable. `--require-approval` needs
`--allow-exec`. Value options also accept `--opt=VALUE`. Tokens are **never** accepted as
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

## Running as an OpenWrt service

`openwrt/` contains a procd init script and a UCI config template:

```sh
cp tiny-node /usr/bin/tiny-node && chmod 755 /usr/bin/tiny-node
cp openwrt/tiny-node.init /etc/init.d/tiny-node && chmod 755 /etc/init.d/tiny-node
cp openwrt/tiny-node.config /etc/config/tiny-node && chmod 600 /etc/config/tiny-node
mkdir -m 700 -p /etc/tiny-node
uci set tiny-node.main.url='wss://your-gateway/'
uci set tiny-node.main.enabled=1
uci commit tiny-node
/etc/init.d/tiny-node enable
/etc/init.d/tiny-node start
logread -e tiny-node
```

For the first pairing set `bootstrap_token_file` to a mode-0600 file in the
state directory, approve the device and its command surface on the Gateway,
then remove the option and the file. The state directory lives on flash, so
the device identity survives reboots. To keep the node across a firmware
upgrade, add `/usr/bin/tiny-node`, `/etc/init.d/tiny-node` and
`/etc/tiny-node/` to `/etc/sysupgrade.conf` (`/etc/config` is kept anyway).
procd restarts the node 30 seconds after a crash or a rejected connection.

## Running commands

With the node connected, the Gateway can run commands on it like on any
node, for example `exec host=node` with this node selected. Each request is
executed as an argv vector, with `cwd`, `env` (loader and interpreter hooks
such as `PATH`, `LD_*`, `PYTHONPATH` are rejected) and `timeoutMs` (default
30 min, max 60 min). stdin is `/dev/null`; on timeout the whole process group
is killed. Output is capped at 200,000 bytes per command.

Commands run in parallel, up to 8 at a time; a further request is answered
immediately with `too many concurrent commands`. A single `poll()` loop
serves the Gateway connection and all running commands, so pings and new
requests are handled while long commands run.

If the connection drops, running commands keep running. A command that
finishes while the node is disconnected keeps its result (and its slot)
until the node has reconnected; the result is then sent with the original
request id. Whether the Gateway still accepts a late result depends on its
own request timeout. Connecting and the TLS handshake are limited to 10
seconds so running commands stay serviced during reconnect attempts.

The Gateway's own exec policy still applies. In the default mode the node
reports `security=full, ask=off`, i.e. it trusts the Gateway's decision.

### `--require-approval`

The node reports `ask=always` and only executes a command that the Gateway
explicitly approved for exactly the plan the node prepared:

- argv, working directory, agent/session and environment must match;
- the executable is pinned by path **and content hash**, the working
  directory by device/inode; any change in between denies the run;
- a plan is single-use and expires after 30 minutes or on disconnect; up to
  8 plans can be pending at once (a request the Gateway denied never reaches
  the node, so its plan simply expires or is evicted as the oldest).

To keep this binding sound, only a conservative subset is accepted: an
absolute path to a regular, non-writable, non-script executable, no shell or
interpreter (`sh`, `python`, `awk`, …), BusyBox only for `echo`, `printf`,
`true`, `false`, `id`, `uname`. Shell input from `exec` is accepted only if it
is plain whitespace-separated words; quotes, pipes, redirection, variables and
command chaining are rejected.

## File transfer

With `--allow-files` the node offers the node commands of OpenClaw's
[File Transfer plugin](https://docs.openclaw.ai/nodes/file-transfers):

| Command | Gateway tool | What it does |
| --- | --- | --- |
| `file.fetch` | `file_fetch` | Read a file (up to 16 MiB) as base64 with size, SHA-256 and MIME type |
| `file.write` | `file_write` | Write a file (up to 16 MiB), optionally creating parents or overwriting |
| `dir.list` | `dir_list` | List a directory with paging (default 200, max 5000 entries) |
| `file.stat` | (workspace use) | Type, size and modification time of a file or directory |

The Gateway decides which paths are allowed. Before every access it sends a
`preflightOnly` request; the node answers with the canonical path and the
filesystem identity (device/inode of the file, or of the directory a new file
will be created in). The real request must still resolve to the same path and
identity, so a file or directory swapped in between is rejected with
`CANONICAL_PATH_CHANGED`. Paths through symlinks are rejected unless the
policy sets `followSymlinks`; writing through a final symlink is always
refused. New files are created without ever replacing an existing file;
`overwrite` rewrites the authorized file in place. An optional
`expectedSha256` is verified before anything is written.

To use it, the Gateway needs three things for this node:

1. The commands in its allowlist: `gateway.nodes.commands.allow` with
   `file.fetch`, `file.write`, `dir.list` (and `file.stat` if needed).
2. A path policy under `plugins.entries.file-transfer.config.nodes.<nodeId>`,
   for example:
   ```json5
   { ask: "off", allowReadPaths: ["/tmp/share", "/tmp/share/**"],
     allowWritePaths: ["/tmp/share", "/tmp/share/**"], followSymlinks: false }
   ```
3. An approved command surface: after the first start with `--allow-files`,
   approve the request shown by `openclaw nodes pending` with
   `openclaw nodes approve <requestId>`.

Node-to-node copies go through the Gateway: `file_fetch` from one node stores
the bytes and returns a `mediaId`; `file_write` with `sourceMediaId` writes
them to another node.

Not supported: `dir.fetch` (tree archives), binary streaming `file.fetch`,
`rootPath`, and the workspace-only `file.create`, `workspace.memory` and
`workspace.skills` commands.

## Host stats

Right after connecting and then every 60 seconds the node sends
`node.event` / `node.host.stats` with `cpuCount`, `loadAverage` (1/5/15 min,
omitted when all three are 0), `memoryTotalBytes` / `memoryFreeBytes`
(`MemAvailable` from `/proc/meminfo`) and `diskTotalBytes` /
`diskAvailableBytes` of the volume holding `$HOME` (or `/`). The Gateway
shows them as `hostStats` in `openclaw nodes describe` and as node meters in
the Control UI.

## Security notes

- `--allow-exec` hands remote process execution to the Gateway with the
  privileges of the node's user. Run it as a dedicated, unprivileged user where
  the device allows that.
- `--allow-files` lets the Gateway read and write any file the node's user
  can access; the Gateway's path policy is the only path restriction.
  `--require-approval` does not apply to file commands.
- The state directory and token files are checked for owner and mode on every
  start; the node refuses to use them if they are too open.
- Never put tokens or the device key into Git, command lines, logs or chat.
- Pairing leaves a device record on the Gateway until it is removed there.

## Limitations

- No OpenWrt package (`.apk`) yet; install the binary and the procd files by hand.
- No stdin, PTY, streaming output or interactive cancellation.
- `--require-approval` is a conservative subset of OpenClaw's node-host
  approval engine (no allowlists, auto-review or ask-fallback).
- WebSocket support is minimal: text frames only, no fragmentation, no
  proxy, no IPv6 literal in `--url`. Messages are limited to 24 MiB.
- A large file transfer is sent and received in one blocking frame; other
  work waits until it is through.

## Building and testing

```sh
make            # native build: build/tiny-node-native
make test       # CLI, mock Gateway, approval, parallel, file and reconnect tests
make armv7      # router build: build/tiny-node-armv7
```

The router build needs the OpenWrt SDK and a few inputs; see
[docs/development.md](docs/development.md) for the toolchain, the source
layout and how to test on a real router.

## Verification status

On 2026-12-22 the 53,620-byte router build passed the native (also under
ASan/UBSan) and router mock tests, including file transfer and commands that
outlive a reconnect. An earlier 36,400-byte build, paired with a real Gateway,
executed
`echo Hello World` on the router via `exec host=node`, reported host stats
that appeared as `hostStats` in `openclaw nodes describe`, and ran a short
command from one session while a 12-second command from another session
was still running.

In `--require-approval` mode, `exec host=node` with
`/bin/busybox echo …` raised an approval request in the Control UI; after it
was approved there, the Gateway sent `approved=true`,
`approvalDecision=allow-once` with the prepared plan, and the node verified
the binding and ran the command. Denying the request in the Control UI
stopped it on the Gateway (`user-denied`); the node never received it.
Node-side denial of changed or missing approvals and expiry are covered by
the mock tests.

The node trusts the Gateway's approval fields: it cannot tell whether a
human or a Gateway-side policy produced an `allow-once`. Keep the Gateway's
own approval policy as strict as the node requires.
