#!/usr/bin/env bash
# 构建 ZSign.xcframework（iphoneos arm64 + iphonesimulator arm64）并准备 OpenSSL.xcframework
# 组成：zsign 源码（排除 CLI main）+ Vendor/zsign_glue/ZSignGlue.cpp + OpenSSL 静态库/头文件
# 产物：
#   Vendor/ZSign.xcframework     ios-arm64 + ios-arm64-simulator 双切片 libzsign.a + Headers
#   Vendor/OpenSSL.xcframework   krzyzanowskim/OpenSSL 预编译包（固定版本 + SHA-256 校验）
# 供应链固定：zsign 与 OpenSSL 都钉死版本，升级时同步更新下面的常量与校验值。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENDOR="$ROOT/VENDOR"
WORK="$VENDOR/.build-zsign"
OUT="$VENDOR/ZSign.xcframework"
OPENSSL_OUT="$VENDOR/OpenSSL.xcframework"
ZSIGN_REPO="https://github.com/zhlynn/zsign.git"
ZSIGN_REF="${ZSIGN_REF:-9299685bab7ef99827e06e5dfda93af747386590}"
OPENSSL_TAG="4.1.1000"
OPENSSL_SHA256="ddd170787481af63534baaef56ed26839eccbb022d1eb8580dd9d2847fc5fcec"
OPENSSL_URL="https://github.com/krzyzanowskim/OpenSSL/releases/download/${OPENSSL_TAG}/OpenSSL.xcframework.zip"

mkdir -p "$WORK"
cd "$WORK"

echo "==> 准备 zsign 源码（固定提交 ${ZSIGN_REF}）"
if [ ! -d zsign-src/.git ]; then
  git clone "$ZSIGN_REPO" zsign-src
fi
git -C zsign-src fetch --depth 1 origin "$ZSIGN_REF"
git -C zsign-src checkout --quiet "$ZSIGN_REF"

echo "==> 准备 OpenSSL.xcframework（固定 ${OPENSSL_TAG}，校验 SHA-256）"
if [ ! -d "$OPENSSL_OUT" ]; then
  rm -rf openssl-extract openssl.zip
  mkdir -p openssl-extract
  curl -fsSL --retry 3 --retry-delay 3 -o openssl.zip "$OPENSSL_URL"
  echo "${OPENSSL_SHA256}  openssl.zip" | shasum -a 256 -c -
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

SRC="$WORK/zsign-src/src"
INCLUDES="-I$SRC -I$SRC/common -I$SRC/third-party -I$OPENSSL_HEADERS -I$ROOT/Vendor/zsign_glue"

# build_slice <sdk> <min-version-flag> <输出静态库>
build_slice() {
  local sdk_name="$1" min_flag="$2" out_lib="$3"
  local sdk cxx cc obj
  sdk="$(xcrun --sdk "$sdk_name" --show-sdk-path)"
  cxx="$(xcrun --sdk "$sdk_name" -f clang++)"
  cc="$(xcrun --sdk "$sdk_name" -f clang)"
  obj="$WORK/obj-$sdk_name"
  rm -rf "$obj" && mkdir -p "$obj"
  local flags="-arch arm64 $min_flag -isysroot $sdk -O2 -DNDEBUG -w"

  echo "==> 编译 zsign 源码（${sdk_name}）"
  local index=0 file name base
  for file in "$SRC"/*.cpp; do
    name="$(basename "$file")"
    if [ "$name" = "zsign.cpp" ]; then continue; fi   # CLI main，不编入库
    index=$((index + 1))
    "$cxx" $flags -std=c++17 $INCLUDES -c "$file" -o "$obj/z_${index}_${name%.cpp}.o"
  done

  echo "==> 编译 common 源码（${sdk_name}）"
  for file in "$SRC"/common/*.cpp; do
    name="$(basename "$file")"
    index=$((index + 1))
    "$cxx" $flags -std=c++17 $INCLUDES -c "$file" -o "$obj/c_${index}_${name%.cpp}.o"
  done

  echo "==> 编译 third-party（${sdk_name}）"
  while IFS= read -r -d '' file; do
    base="$(basename "$file")"
    case "$base" in
      iowin32*|*win32*) continue ;;   # Windows 专用实现，iOS 不需要
    esac
    index=$((index + 1))
    case "$file" in
      *.c)   "$cc" $flags $INCLUDES -c "$file" -o "$obj/t_${index}_${base%.c}.o" ;;
      *.cpp) "$cxx" $flags -std=c++17 $INCLUDES -c "$file" -o "$obj/t_${index}_${base%.cpp}.o" ;;
    esac
  done < <(find "$SRC/third-party" -type f \( -name '*.c' -o -name '*.cpp' \) -print0)

  echo "==> 编译胶水层 ZSignGlue.cpp（${sdk_name}）"
  "$cxx" $flags -std=c++17 $INCLUDES -c "$ROOT/Vendor/zsign_glue/ZSignGlue.cpp" -o "$obj/glue.o"

  echo "==> 打包静态库（${sdk_name}）"
  rm -f "$out_lib"
  libtool -static -o "$out_lib" "$obj"/*.o
}

build_slice iphoneos "-miphoneos-version-min=17.0" "$WORK/libzsign-device.a"
build_slice iphonesimulator "-mios-simulator-version-min=17.0" "$WORK/libzsign-simulator.a"

echo "==> 导出头文件"
rm -rf "$WORK/headers" && mkdir -p "$WORK/headers"
cp "$SRC"/*.h "$WORK/headers/" 2>/dev/null || true
cp "$SRC"/common/*.h "$WORK/headers/" 2>/dev/null || true
cp "$ROOT/Vendor/zsign_glue/ZSignGlue.h" "$WORK/headers/"

echo "==> 生成 xcframework（真机 + 模拟器）"
rm -rf "$OUT"
xcodebuild -create-xcframework \
  -library "$WORK/libzsign-device.a" -headers "$WORK/headers" \
  -library "$WORK/libzsign-simulator.a" -headers "$WORK/headers" \
  -output "$OUT"
echo "完成：$OUT"
echo "完成：$OPENSSL_OUT"
