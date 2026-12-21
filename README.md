# openclaw-tiny-node

Experimental minimal OpenClaw process node for resource-constrained OpenWrt routers.

## Goal

Minimize the **deployed binary size**, while retaining authenticated WSS node
pairing and arbitrary process execution with stdout, stderr, exit status, and
later optional stdin/cancellation. The gateway remains responsible for operator
approval policy. The router client must still verify TLS and its authenticated
node session; it must not accept unauthenticated process requests.

This repository is an early platform feasibility experiment, **not yet a node**.
Do not deploy it as a service or treat it as a secure remote-execution program.

## Platform smoke test

`hello.c` uses only libc and confirms that a cross-built ARMv7 musl executable
runs on the target OpenWrt platform. With the exact matching OpenWrt SDK
sysroot, Clang 21 and lld 21, the stripped PIE executable was **3,204 bytes**
(`-Os -ffunction-sections -fdata-sections -Wl,--gc-sections -Wl,-s`). It was
copied to `/tmp` and executed successfully on the router. This size is **not**
an estimate for the eventual WSS/TLS/Ed25519/process client.

## Next validation gates

1. Implement only the required Gateway protocol v4 node handshake and signed
   device identity, including pairing and device-token persistence.
2. Implement `system.run.prepare` and `system.run` compatible with Gateway
   approvals, process output, exit and cancellation; test against a mock Gateway.
3. Cross-build for ARMv7 musl, inspect dynamic dependencies, run on the router
   temporarily, pair to the actual Gateway and verify a harmless command.
4. Compare size with a reference build, then trim code/dependencies without
   weakening TLS verification or node authentication.

No tokens, private keys, or router configuration belong in this repository.
