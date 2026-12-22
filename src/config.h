/* Build-time constants shared by all modules. */
#ifndef TINY_NODE_CONFIG_H
#define TINY_NODE_CONFIG_H

#define TINY_NODE_NAME "tiny-node"
#ifndef TINY_NODE_VERSION
#define TINY_NODE_VERSION "0.2.0"
#endif

/* OpenClaw Gateway protocol revision and client identity of this node. */
#define PROTOCOL_VERSION 4
#define CLIENT_ID "node-host"
#define CLIENT_PLATFORM "linux"

/* Limits for untrusted input and process output. */
/* Largest WebSocket message: a 16 MiB file.write is ~22.4 MiB as base64. */
#define MAX_FRAME_BYTES (24 * 1024 * 1024)
/* Largest file moved by file.fetch / file.write. */
#define MAX_FILE_BYTES (16 * 1024 * 1024)
#define MAX_OUTPUT_BYTES 200000
#define MAX_ARGV 128
#define MAX_TOKEN_BYTES 512
#define MAX_ENV_NAME_BYTES 128
#define MAX_ENV_VALUE_BYTES 8192
#define MAX_SHELL_TEXT_BYTES 8192

/* system.run timeouts in milliseconds. */
#define DEFAULT_TIMEOUT_MS 1800000
#define MAX_TIMEOUT_MS 3600000
/* Grace period for descendants that keep output pipes open after a kill. */
#define KILL_GRACE_MS 2000

/* Commands that may run at the same time; more are rejected. */
#define MAX_JOBS 8

/* Lifetime and number of prepared plans in --require-approval mode. */
#define APPROVAL_TTL_SECONDS 1800
#define MAX_PENDING_APPROVALS 8

/* node.host.stats cadence, as used by OpenClaw's own node hosts. */
#define HOST_STATS_INTERVAL_MS 60000

/* Socket limits: connect + handshake, and a Gateway stalled mid-frame. */
#define CONNECT_TIMEOUT_SECONDS 10
#define STALL_TIMEOUT_SECONDS 60

/* Reconnect backoff: 2^n seconds, n capped at this value (max 32 s). */
#define MAX_BACKOFF_SHIFT 5

/* Process exit codes (also documented in --help). */
#define EXIT_RUNTIME 1
#define EXIT_REJECTED 2
#define EXIT_USAGE 64

#endif
