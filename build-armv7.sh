#!/bin/sh
set -eu

# Matching OpenWrt SDK/toolchain and the target's shared library files are
# inputs. The temporary link stubs are never deployed; only the four NEEDED
# SONAMEs in the resulting executable are loaded by the router.
: "${OPENWRT_SDK:?Set OPENWRT_SDK to the matching OpenWrt SDK}"
: "${OPENSSL_HEADERS:?Set OPENSSL_HEADERS to compatible OpenSSL headers root}"
: "${JSON_HEADERS:?Set JSON_HEADERS to json-c headers root}"
: "${SSL_LIB:?Set SSL_LIB to target libssl.so.3}"
: "${CRYPTO_LIB:?Set CRYPTO_LIB to target libcrypto.so.3}"
: "${JSON_LIB:?Set JSON_LIB to target libjson-c.so.5}"

cd "$(dirname "$0")"
toolchain=$(find "$OPENWRT_SDK/staging_dir" -maxdepth 1 -type d -name 'toolchain-*' | head -1)
test -n "$toolchain"
gccdir=$(find "$toolchain/lib/gcc" -mindepth 2 -maxdepth 2 -type d | head -1)
test -n "$gccdir"
mkdir -p build/stubs
export NODE_OBJECT="$PWD/build/node.o" STUB_DIR="$PWD/build/stubs"
clang-21 --target=armv7-linux-musleabihf --sysroot="$toolchain" \
  -mcpu=cortex-a9 -mfpu=vfpv3-d16 -mfloat-abi=hard -Oz \
  -ffunction-sections -fdata-sections -I "$OPENSSL_HEADERS" \
  -I "$JSON_HEADERS" -c node.c -o "$NODE_OBJECT"
python3 link-stubs.py
for lib in ssl crypto json-c; do
  soname="lib$lib.so.3"
  test "$lib" != json-c || soname=libjson-c.so.5
  clang-21 --target=armv7-linux-musleabihf -mfloat-abi=hard -nostdlib \
    -shared -fuse-ld=lld -Wl,-soname,"$soname" \
    "$STUB_DIR/$lib.s" -o "$STUB_DIR/lib$lib.so"
done
clang-21 --target=armv7-linux-musleabihf --sysroot="$toolchain" \
  -B "$gccdir" -mcpu=cortex-a9 -mfpu=vfpv3-d16 -mfloat-abi=hard \
  -Oz -ffunction-sections -fdata-sections -Wl,--gc-sections -fuse-ld=lld \
  -I "$OPENSSL_HEADERS" -I "$JSON_HEADERS" -L "$gccdir" -L "$toolchain/lib" \
  -L "$STUB_DIR" -flto -fno-unwind-tables -fno-asynchronous-unwind-tables -Wl,--icf=all -Wl,--build-id=none -Wl,--hash-style=gnu node.c -o build/tiny-node-armv7 -lssl -lcrypto -ljson-c
arm-linux-gnueabihf-strip build/tiny-node-armv7
file build/tiny-node-armv7
readelf -d build/tiny-node-armv7 | grep NEEDED
wc -c build/tiny-node-armv7
