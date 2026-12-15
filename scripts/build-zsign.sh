#!/usr/bin/env bash
# 构建 ZSign.xcframework（iphoneos arm64）
# 组成：zsign 源码（排除 CLI main）+ 预编译 OpenSSL 头文件 + Vendor/zsign_glue/ZSignGlue.cpp
# 产物：Vendor/ZSign.xcframework（ios-arm64/libzsign.a + ios-arm64/Headers）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENDOR="$ROOT/Vendor"
WORK="$VENDOR/.build-zsign"
OUT="$VENDOR/ZSign.xcframework"
ZSIGN_REPO="https://github.com/zhlynn/zsign.git"
ZSIGN_REF="${ZSIGN_REF:-master}"

mkdir -p "$WORK"
cd "$WORK"

echo "==> 准备 zsign 源码"
if [ ! -d zsign-src/.git ]; then
  git clone --depth 1 --branch "$ZSIGN_REF" "$ZSIGN_REPO" zsign-src
fi

echo "==> 准备 OpenSSL 头文件"
if [ ! -d openssl-xcf ]; then
  AUTH_ARGS=()
  if [ -n "${GH_TOKEN:-}" ]; then
    AUTH_ARGS=(-H "Authorization: Bearer ${GH_TOKEN}")
  fi
  ASSET_URL="$(curl -fsSL "${AUTH_ARGS[@]}" https://api.github.com/repos/krzyzanowskim/OpenSSL/releases/latest \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); assets=d.get("assets", []); print(next((a["browser_download_url"] for a in assets if "xcframework" in a["name"].lower() and a["name"].endswith(".zip")), next((a["browser_download_url"] for a in assets if a["name"].endswith(".zip")), "")))')"
  if [ -z "$ASSET_URL" ]; then
    echo "无法解析 OpenSSL.xcframework 下载地址" >&2
    exit 1
  fi
  curl -fsSL -o openssl.zip "$ASSET_URL"
  mkdir -p openssl-xcf
  unzip -q -o openssl.zip -d openssl-xcf
fi

OPENSSL_HEADERS="$(find openssl-xcf -type d -path '*OpenSSL.framework/Headers' | head -n 1 || true)"
if [ -z "$OPENSSL_HEADERS" ]; then
  OPENSSL_HEADERS="$(find openssl-xcf -type d -name Headers | head -n 1 || true)"
fi
if [ -z "$OPENSSL_HEADERS" ]; then
  echo "找不到 OpenSSL 头文件目录" >&2
  exit 1
fi
echo "    OpenSSL headers: $OPENSSL_HEADERS"

SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
CXX="$(xcrun --sdk iphoneos -f clang++)"
CC="$(xcrun --sdk iphoneos -f clang)"
SRC="$WORK/zsign-src/src"
OBJ="$WORK/obj"
rm -rf "$OBJ" && mkdir -p "$OBJ"

INCLUDES="-I$SRC -I$SRC/common -I$SRC/third-party -I$OPENSSL_HEADERS -I$ROOT/Vendor/zsign_glue"
FLAGS="-arch arm64 -miphoneos-version-min=17.0 -isysroot $SDK -O2 -DNDEBUG -w"

echo "==> 编译 zsign 源码"
index=0
for file in "$SRC"/*.cpp; do
  name="$(basename "$file")"
  if [ "$name" = "zsign.cpp" ]; then continue; fi   # CLI main，不编入库
  index=$((index + 1))
  "$CXX" $FLAGS -std=c++17 $INCLUDES -c "$file" -o "$OBJ/z_${index}_${name%.cpp}.o"
done

echo "==> 编译 third-party（zlib / minizip）"
while IFS= read -r -d '' file; do
  index=$((index + 1))
  base="$(basename "$file")"
  case "$file" in
    *.c)   "$CC" $FLAGS $INCLUDES -c "$file" -o "$OBJ/t_${index}_${base%.c}.o" ;;
    *.cpp) "$CXX" $FLAGS -std=c++17 $INCLUDES -c "$file" -o "$OBJ/t_${index}_${base%.cpp}.o" ;;
  esac
done < <(find "$SRC/third-party" -type f \( -name '*.c' -o -name '*.cpp' \) -print0)

echo "==> 编译胶水层 ZSignGlue.cpp"
"$CXX" $FLAGS -std=c++17 $INCLUDES -c "$ROOT/Vendor/zsign_glue/ZSignGlue.cpp" -o "$OBJ/glue.o"

echo "==> 打包静态库"
rm -f "$WORK/libzsign.a"
libtool -static -o "$WORK/libzsign.a" "$OBJ"/*.o

echo "==> 导出头文件"
rm -rf "$WORK/headers" && mkdir -p "$WORK/headers"
cp "$SRC"/*.h "$WORK/headers/" 2>/dev/null || true
cp "$SRC"/common/*.h "$WORK/headers/" 2>/dev/null || true
cp "$ROOT/Vendor/zsign_glue/ZSignGlue.h" "$WORK/headers/"

echo "==> 生成 xcframework"
rm -rf "$OUT"
xcodebuild -create-xcframework -library "$WORK/libzsign.a" -headers "$WORK/headers" -output "$OUT"
echo "完成：$OUT"
