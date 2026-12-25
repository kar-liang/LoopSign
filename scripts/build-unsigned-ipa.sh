#!/usr/bin/env bash
# 云构建：生成 Xcode 工程并编译未签名 IPA（含内置回环 PacketTunnel 扩展）。
# 产出：build/LoopSign-unsigned.ipa
set -euo pipefail
python3 scripts/make_icon.py

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ ! -d Vendor/ZSign.xcframework ]; then
  if [ "${ALLOW_ZSIGN_STUB:-0}" = "1" ]; then
    echo "Vendor/ZSign.xcframework 不存在，按 ALLOW_ZSIGN_STUB=1 生成桩库" >&2
    bash scripts/make-zsign-stub.sh
  else
    echo "Vendor/ZSign.xcframework 不存在：请先运行 scripts/build-zsign.sh（桩库需显式 ALLOW_ZSIGN_STUB=1）" >&2
    exit 1
  fi
fi

echo "==> 生成 Xcode 工程"
xcodegen generate

echo "==> 编译 Release（未签名）"
xcodebuild \
  -project LoopSign.xcodeproj \
  -scheme LoopSign \
  -configuration Release \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  -derivedDataPath build/DerivedData \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  build

APP="build/DerivedData/Build/Products/Release-iphoneos/LoopSign.app"
if [ ! -d "$APP" ]; then
  echo "找不到构建产物：$APP" >&2
  exit 1
fi

# 内置回环扩展必须随包嵌入（校验放这里：CI 的 cloud-build.yml 直接跑本脚本）
APPEX="$APP/PlugIns/LoopbackTunnel.appex"
if [ ! -x "$APPEX/LoopbackTunnel" ]; then
  echo "找不到内置回环扩展：$APPEX" >&2
  exit 1
fi
/usr/libexec/PlistBuddy -c "Print :NSExtension:NSExtensionPointIdentifier" "$APPEX/Info.plist" \
  | grep -q "com.apple.networkextension.packet-tunnel"

echo "==> 打包未签名 IPA"
rm -rf build/ipa build/LoopSign-unsigned.ipa
mkdir -p build/ipa/Payload
cp -R "$APP" build/ipa/Payload/
(cd build/ipa && zip -qry ../LoopSign-unsigned.ipa Payload)
ls -lh build/LoopSign-unsigned.ipa
