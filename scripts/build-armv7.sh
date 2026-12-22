#!/bin/sh
# Cross-build build/tiny-node-armv7 for ARMv7 (Cortex-A9, hard-float) musl
# OpenWrt. See docs/development.md for the inputs and why link stubs exist.
#
# The temporary link stubs are never deployed; at runtime the router loads
# its own libssl.so.3, libcrypto.so.3, libjson-c.so.5 and musl libc.
set -eu

: "${OPENWRT_SDK:?Set OPENWRT_SDK to the matching OpenWrt SDK}"
: "${OPENSSL_HEADERS:?Set OPENSSL_HEADERS to compatible OpenSSL headers root}"
: "${JSON_HEADERS:?Set JSON_HEADERS to json-c headers root}"
: "${SSL_LIB:?Set SSL_LIB to target libssl.so.3}"
: "${CRYPTO_LIB:?Set CRYPTO_LIB to target libcrypto.so.3}"
: "${JSON_LIB:?Set JSON_LIB to target libjson-c.so.5}"
CLANG=${CLANG:-clang-21}
STRIP=${STRIP:-arm-linux-gnueabihf-strip}
export SSL_LIB CRYPTO_LIB JSON_LIB

cd "$(dirname "$0")/.."
toolchain=$(find "$OPENWRT_SDK/staging_dir" -maxdepth 1 -type d -name 'toolchain-*' | head -1)
test -n "$toolchain" || { echo "no toolchain in $OPENWRT_SDK" >&2; exit 1; }
gccdir=$(find "$toolchain/lib/gcc" -mindepth 2 -maxdepth 2 -type d | head -1)
test -n "$gccdir" || { echo "no gcc runtime in $toolchain" >&2; exit 1; }

out=build/armv7
rm -rf "$out"
mkdir -p "$out/obj" "$out/stubs"
target="--target=armv7-linux-musleabihf --sysroot=$toolchain"
cpu="-mcpu=cortex-a9 -mfpu=vfpv3-d16 -mfloat-abi=hard"
includes="-I $OPENSSL_HEADERS -I $JSON_HEADERS"
version=${TINY_NODE_VERSION:-}

# 1. Plain objects, only to learn which library symbols are imported.
for src in src/*.c; do
  obj="$out/obj/$(basename "$src" .c).o"
  # shellcheck disable=SC2086
  $CLANG $target $cpu -Oz $includes -c "$src" -o "$obj"
done

# 2. Symbol-only stand-ins for the stripped OpenWrt libraries.
python3 scripts/link-stubs.py "$out/stubs" "$out"/obj/*.o
for lib in ssl crypto json-c; do
  soname="lib$lib.so.3"
  test "$lib" != json-c || soname=libjson-c.so.5
  $CLANG --target=armv7-linux-musleabihf -mfloat-abi=hard -nostdlib \
    -shared -fuse-ld=lld -Wl,-soname,"$soname" \
    "$out/stubs/$lib.s" -o "$out/stubs/lib$lib.so"
done

# 3. Size-optimised LTO link of all sources.
# shellcheck disable=SC2086
$CLANG $target -B "$gccdir" $cpu -Oz $includes \
  ${version:+-DTINY_NODE_VERSION="\"$version\""} \
  -ffunction-sections -fdata-sections -flto \
  -fno-unwind-tables -fno-asynchronous-unwind-tables \
  -fuse-ld=lld -Wl,--gc-sections -Wl,--icf=all -Wl,--build-id=none \
  -Wl,--hash-style=gnu -L "$gccdir" -L "$toolchain/lib" -L "$out/stubs" \
  src/*.c -o build/tiny-node-armv7 -lssl -lcrypto -ljson-c
"$STRIP" build/tiny-node-armv7

file build/tiny-node-armv7
readelf -d build/tiny-node-armv7 | grep NEEDED
# Only the router's own libraries may be needed; a libgcc_s entry means a
# compiler runtime helper slipped in (see docs/development.md).
if readelf -d build/tiny-node-armv7 | grep NEEDED |
  grep -vqE "\[(libssl\.so\.3|libcrypto\.so\.3|libjson-c\.so\.5|libc\.so)\]"; then
  echo "unexpected shared library dependency" >&2
  exit 1
fi
wc -c build/tiny-node-armv7
