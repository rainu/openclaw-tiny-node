#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
SDK=${OPENWRT_SDK:-/workspace/cache/openwrt/openwrt-sdk-25.12.5-mvebu-cortexa9_gcc-14.3.0_musl_eabi.Linux-x86_64}
TOOLCHAIN=$(find "$SDK/staging_dir" -maxdepth 1 -type d -name 'toolchain-*' | head -1)
GCCDIR=$(find "$TOOLCHAIN/lib/gcc" -mindepth 2 -maxdepth 2 -type d | head -1)
OPENSSL_HEADERS=${OPENSSL_HEADERS:-/workspace/cache/ossl-headers}
JSON_HEADERS=${JSON_HEADERS:-/workspace/cache/json-headers}
OUT="$ROOT/build/rust-ffi"
mkdir -p "$OUT"
for spec in 'crypto:3:SHA256' 'json-c:5:json_tokener_parse,json_object_put'; do
  lib=${spec%%:*}; rest=${spec#*:}; ver=${rest%%:*}; symbols=${rest#*:}
  : > "$OUT/$lib.s"
  oldifs=$IFS; IFS=,
  for symbol in $symbols; do printf '.globl %s\n.type %s,%%function\n%s:\n bx lr\n' "$symbol" "$symbol" "$symbol" >> "$OUT/$lib.s"; done
  IFS=$oldifs
  clang-21 --target=armv7-linux-musleabihf -mfloat-abi=hard -nostdlib -shared -fuse-ld=lld \
    -Wl,-soname,"lib$lib.so.$ver" "$OUT/$lib.s" -o "$OUT/lib$lib.so"
done
cat > "$OUT/linker" <<LINK
#!/bin/sh
exec clang-21 --target=armv7-linux-musleabihf --sysroot="$TOOLCHAIN" \\
  -mcpu=cortex-a9 -mfpu=vfpv3-d16 -mfloat-abi=hard -fuse-ld=lld \\
  -Wl,--gc-sections -Wl,--build-id=none -B "$GCCDIR" -L "$GCCDIR" -L "$TOOLCHAIN/lib" -L "$OUT" "\$@"
LINK
chmod +x "$OUT/linker"
cd "$ROOT/experiments/rust-ffi"
rustc main.rs --target armv7-unknown-linux-musleabihf -C linker="$OUT/linker" \
  -C target-feature=-crt-static -C opt-level=z -C lto=fat -C codegen-units=1 -C panic=abort -C strip=symbols \
  -o "$OUT/rust-ffi-armv7"
clang-21 --target=armv7-linux-musleabihf --sysroot="$TOOLCHAIN" \
  -mcpu=cortex-a9 -mfpu=vfpv3-d16 -mfloat-abi=hard -Oz -Wall -Wextra -Werror -fuse-ld=lld \
  -B "$GCCDIR" -L "$GCCDIR" -L "$TOOLCHAIN/lib" -I "$OPENSSL_HEADERS" -I "$JSON_HEADERS" \
  -L "$OUT" baseline.c -o "$OUT/c-ffi-armv7" -lcrypto -ljson-c
arm-linux-gnueabihf-strip "$OUT/c-ffi-armv7"
for exe in "$OUT"/*-armv7; do file "$exe"; stat -c '%n %s' "$exe"; readelf -d "$exe" | grep NEEDED; done
