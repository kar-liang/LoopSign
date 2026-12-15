#!/usr/bin/env bash
# 桩版 ZSign.xcframework / OpenSSL.xcframework：当 zsign 源码构建失败时兜底，
# 保证 App 仍可编译链接。运行时 LSZSignRun 返回 -1，界面提示「签名引擎不可用」。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$ROOT/Vendor/.build-zsign-stub"
OUT="$ROOT/Vendor/ZSign.xcframework"
OPENSSL_OUT="$ROOT/Vendor/OpenSSL.xcframework"

rm -rf "$WORK" && mkdir -p "$WORK/headers"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
CC="$(xcrun --sdk iphoneos -f clang)"

"$CC" -arch arm64 -miphoneos-version-min=17.0 -isysroot "$SDK" -O2 \
  -I"$ROOT/Vendor/zsign_glue" \
  -c "$ROOT/Vendor/zsign_glue/ZSignStub.c" -o "$WORK/ZSignStub.o"

libtool -static -o "$WORK/libzsign.a" "$WORK/ZSignStub.o"
cp "$ROOT/Vendor/zsign_glue/ZSignGlue.h" "$WORK/headers/"

rm -rf "$OUT"
xcodebuild -create-xcframework -library "$WORK/libzsign.a" -headers "$WORK/headers" -output "$OUT"
echo "完成（桩库）：$OUT"

if [ ! -d "$OPENSSL_OUT" ]; then
  mkdir -p "$WORK/openssl/headers"
  printf 'int loopsign_openssl_stub(void);\n' > "$WORK/openssl/headers/loopsign_openssl_stub.h"
  printf 'int loopsign_openssl_stub(void) { return 0; }\n' > "$WORK/openssl/stub.c"
  "$CC" -arch arm64 -miphoneos-version-min=17.0 -isysroot "$SDK" -O2 \
    -c "$WORK/openssl/stub.c" -o "$WORK/openssl/stub.o"
  libtool -static -o "$WORK/openssl/libOpenSSL.a" "$WORK/openssl/stub.o"
  xcodebuild -create-xcframework -library "$WORK/openssl/libOpenSSL.a" -headers "$WORK/openssl/headers" -output "$OPENSSL_OUT"
  echo "完成（OpenSSL 桩库）：$OPENSSL_OUT"
fi
