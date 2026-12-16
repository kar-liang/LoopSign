#!/usr/bin/env bash
# 桩版 ZSign.xcframework / OpenSSL.xcframework：仅供本地快速编译验证（CI 已改为 zsign 构建失败即报错）。
# 运行时 LSZSignRun 返回 -1、SRP fail-closed，界面提示「签名引擎不可用」。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$ROOT/Vendor/.build-zsign-stub"
OUT="$ROOT/Vendor/ZSign.xcframework"
OPENSSL_OUT="$ROOT/Vendor/OpenSSL.xcframework"

rm -rf "$WORK" && mkdir -p "$WORK/headers"
cp "$ROOT/Vendor/zsign_glue/ZSignGlue.h" "$WORK/headers/"

build_stub_slice() {
  local sdk_name="$1" min_flag="$2" source="$3" include_dir="$4" out_lib="$5"
  local sdk cc obj
  sdk="$(xcrun --sdk "$sdk_name" --show-sdk-path)"
  cc="$(xcrun --sdk "$sdk_name" -f clang)"
  obj="$WORK/obj-$sdk_name-$(basename "$out_lib" .a)"
  mkdir -p "$obj"
  "$cc" -arch arm64 $min_flag -isysroot "$sdk" -O2 -I"$include_dir" -c "$source" -o "$obj/stub.o"
  libtool -static -o "$out_lib" "$obj/stub.o"
}

build_stub_slice iphoneos "-miphoneos-version-min=17.0" "$ROOT/Vendor/zsign_glue/ZSignStub.c" "$ROOT/Vendor/zsign_glue" "$WORK/libzsign-device.a"
build_stub_slice iphonesimulator "-mios-simulator-version-min=17.0" "$ROOT/Vendor/zsign_glue/ZSignStub.c" "$ROOT/Vendor/zsign_glue" "$WORK/libzsign-simulator.a"

rm -rf "$OUT"
xcodebuild -create-xcframework \
  -library "$WORK/libzsign-device.a" -headers "$WORK/headers" \
  -library "$WORK/libzsign-simulator.a" -headers "$WORK/headers" \
  -output "$OUT"
echo "完成（桩库）：$OUT"

if [ ! -d "$OPENSSL_OUT" ]; then
  mkdir -p "$WORK/openssl/headers"
  printf 'int loopsign_openssl_stub(void);\n' > "$WORK/openssl/headers/loopsign_openssl_stub.h"
  printf 'int loopsign_openssl_stub(void) { return 0; }\n' > "$WORK/openssl/stub.c"
  build_stub_slice iphoneos "-miphoneos-version-min=17.0" "$WORK/openssl/stub.c" "$WORK/openssl/headers" "$WORK/openssl/libOpenSSL-device.a"
  build_stub_slice iphonesimulator "-mios-simulator-version-min=17.0" "$WORK/openssl/stub.c" "$WORK/openssl/headers" "$WORK/openssl/libOpenSSL-simulator.a"
  xcodebuild -create-xcframework \
    -library "$WORK/openssl/libOpenSSL-device.a" -headers "$WORK/openssl/headers" \
    -library "$WORK/openssl/libOpenSSL-simulator.a" -headers "$WORK/openssl/headers" \
    -output "$OPENSSL_OUT"
  echo "完成（OpenSSL 桩库）：$OPENSSL_OUT"
fi
