#!/usr/bin/env bash
# 构建 ZSign.xcframework（iphoneos arm64）并准备 OpenSSL.xcframework（供最终链接）
# 组成：zsign 源码（排除 CLI main）+ Vendor/zsign_glue/ZSignGlue.cpp + OpenSSL 静态库/头文件
# 产物：
#   Vendor/ZSign.xcframework     ios-arm64/libzsign.a + Headers（含 ZSignGlue.h）
#   Vendor/OpenSSL.xcframework   krzyzanowskim/OpenSSL 预编译包（ios/tvos/watchos/simulator 全切片）
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENDOR="$ROOT/Vendor"
WORK="$VENDOR/.build-zsign"
OUT="$VENDOR/ZSign.xcframework"
OPENSSL_OUT="$VENDOR/OpenSSL.xcframework"
ZSIGN_REPO="https://github.com/zhlynn/zsign.git"
ZSIGN_REF="${ZSIGN_REF:-master}"

mkdir -p "$WORK"
cd "$WORK"

echo "==> 准备 zsign 源码"
if [ ! -d zsign-src/.git ]; then
  git clone --depth 1 --branch "$ZSIGN_REF" "$ZSIGN_REPO" zsign-src
fi

echo "==> 准备 OpenSSL.xcframework"
if [ ! -d "$OPENSSL_OUT" ]; then
  AUTH_ARGS=()
  if [ -n "${GH_TOKEN:-}" ]; then
    AUTH_ARGS=(-H "Authorization: Bearer ${GH_TOKEN}")
  fi
  ASSET_URL="$(curl -fsSL "${AUTH_ARGS[@]}" https://api.github.com/repos/krzyzanowskim/OpenSSL/releases/latest \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); assets=d.get("assets", []); print(next((a["browser_download_url"] for a in assets if "xcframework" in a["name"].lower() and a["name"].endswith(".zip")), ""))')"
  if [ -z "$ASSET_URL" ]; then
    echo "无法解析 OpenSSL.xcframework 下载地址" >&2
    exit 1
  fi
  rm -rf openssl-extract openssl.zip
  mkdir -p openssl-extract
  curl -fsSL --retry 3 --retry-delay 3 -o openssl.zip "$ASSET_URL"
  unzip -q -o openssl.zip -d openssl-extract
  FOUND="$(find openssl-extract -maxdepth 3 -type d -name 'OpenSSL.xcframework' | head -n 1 || true)"
  if [ -z "$FOUND" ]; then
    echo "解压后找不到 OpenSSL.xcframework" >&2
    exit 1
  fi
  rm -rf "$OPENSSL_OUT"
  cp -R "$FOUND" "$OPENSSL_OUT"
fi

# OpenSSL 4.x 的 xcframework 里 Headers 是平铺的（bio.h、pem.h…），而 zsign 用 <openssl/xxx.h> 引用；
# 这里建一个 openssl -> 实际头文件目录 的软链，统一成 <openssl/...> 形式。
SRC_HEADERS=""
for candidate in "$OPENSSL_OUT"/ios-arm64/OpenSSL.framework/Headers "$OPENSSL_OUT"/*/OpenSSL.framework/Headers; do
  if [ -f "$candidate/openssl/pem.h" ] || [ -f "$candidate/pem.h" ]; then
    SRC_HEADERS="$candidate"
    break
  fi
done
if [ -z "$SRC_HEADERS" ]; then
  echo "找不到 OpenSSL 头文件目录，包结构：" >&2
  find "$OPENSSL_OUT" -maxdepth 3 | sed "s|$OPENSSL_OUT||" | head -40 >&2
  exit 1
fi
if [ -f "$SRC_HEADERS/openssl/pem.h" ]; then
  OPENSSL_HEADERS="$SRC_HEADERS"
else
  OPENSSL_HEADERS="$WORK/openssl-include"
  rm -rf "$OPENSSL_HEADERS" && mkdir -p "$OPENSSL_HEADERS"
  ln -s "$SRC_HEADERS" "$OPENSSL_HEADERS/openssl"
fi
echo "    OpenSSL headers: $SRC_HEADERS -> $OPENSSL_HEADERS"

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

echo "==> 编译 common 源码（archive / log / sha / fs / json / util / timer）"
for file in "$SRC"/common/*.cpp; do
  name="$(basename "$file")"
  index=$((index + 1))
  "$CXX" $FLAGS -std=c++17 $INCLUDES -c "$file" -o "$OBJ/c_${index}_${name%.cpp}.o"
done

echo "==> 编译 third-party（zlib / minizip）"
while IFS= read -r -d '' file; do
  base="$(basename "$file")"
  case "$base" in
    iowin32*|*win32*) continue ;;   # Windows 专用实现，iOS 不需要
  esac
  index=$((index + 1))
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
echo "完成：$OPENSSL_OUT"
