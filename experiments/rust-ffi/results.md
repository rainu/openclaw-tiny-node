# ARMv7 Rust FFI comparison (2026-12-22)

This branch is an **experiment, not a Rust port of the OpenClaw node**. The C
baseline and Rust program perform the same narrow task: read one JSON document
per line, validate it with the router's `libjson-c.so.5`, hash the bytes with
`libcrypto.so.3` SHA-256, print the hex digest, and reject invalid JSON.
This tests whether Rust can link the existing OpenWrt libraries and gives a
small same-task size/RAM comparison. It does **not** test WSS, device identity,
approvals, process execution, file transfer, or full-node security.

## Build and environment

- Target: Linksys OpenWrt 25.12.5, ARMv7 Cortex-A9, musl.
- Rust 1.100.1, target `armv7-unknown-linux-musleabihf`; clang-21 and the
  matching OpenWrt SDK. `experiments/rust-ffi/build-armv7.sh` builds both.
- Both programs link dynamically against the router's libcrypto and json-c.
  The Rust program also needs `libgcc_s.so.1`, which is present on this router.
- Link-time symbol stubs are generated only for the OpenWrt libraries whose
  section headers are absent; they are **not deployed**. The router loads its
  own libraries. Rust uses `-C target-feature=-crt-static`, `opt-level=z`,
  fat LTO, one codegen unit, `panic=abort`, and stripped symbols.
- Native builds produced identical SHA-256 output before cross-compilation.
  The ARM builds both started and ran on the router. No router service was
  stopped, installed, or replaced; binaries were run from `/tmp`.

## Results

| Program | Stripped ARM binary | Needed libraries | Peak RSS (KiB), three runs | Wall time, three runs |
| --- | ---: | --- | --- | --- |
| Narrow C baseline | 4,412 B | crypto, json-c, libc | 3380, 3536, 3520 | 0.18, 0.18, 0.18 s |
| Narrow Rust `std` program | 281,568 B | json-c, crypto, gcc_s, libc | 3708, 3704, 3516 | 0.16, 0.16, 0.16 s |

Each router run processed 10,000 copies of `{"x":1}` (80,000 input bytes),
with output redirected to `/dev/null`, measured by BusyBox `/usr/bin/time -v`.
Both produced the same digest output for valid JSON, and both returned exit 1
with `invalid JSON` for an invalid input. These short timings and maximum-RSS
figures are noisy; they do not prove a throughput or RAM advantage either way.
The current **full C node** separately builds to 53,620 B. It has vastly more
functionality, so its size is context, **not** an equivalent C/Rust comparison.

## Interpretation

Rust can use existing C libraries on this device. The tested normal-`std`
Rust build did **not** reduce binary size, and there is no clear RAM reduction.
Rust can make its own parsing/state/process logic memory-safe, but every C FFI
boundary needs reviewed `unsafe` code; the libraries remain C, and language
choice does not fix protocol or approval-policy mistakes. A `no_std`/`alloc`-
constrained Rust implementation might be smaller, but would require a
separate design and measurement. Its safety benefit depends on how much code
can remain in safe Rust instead of raw-pointer FFI. The only honest full-node
comparison is a feature-equivalent Rust port, which this branch does not claim.
