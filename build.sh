#!/bin/bash
# IPA Link 构建脚本 — 需要 macOS 13+ 与 Xcode Command Line Tools
set -euo pipefail
cd "$(dirname "$0")"

BUILD=build
APP="$BUILD/IPA 安装链接.app"
mkdir -p "$BUILD"

echo "[1/4] 编译主程序…"
swiftc -O main.swift -o "$BUILD/IPAInstaller" \
    -framework AppKit -framework Network -framework CoreImage -framework Security

echo "[2/4] 准备图标…"
ICON_SRC=assets/icon_1024.png
if [ ! -f "$ICON_SRC" ]; then
    swiftc -O icon.swift -o "$BUILD/iconmaker" -framework AppKit
    "$BUILD/iconmaker" "$BUILD/icon_1024.png"
    ICON_SRC="$BUILD/icon_1024.png"
fi
rm -rf "$BUILD/AppIcon.iconset" && mkdir -p "$BUILD/AppIcon.iconset"
for s in 16 32 128 256 512; do
    sips -z "$s" "$s" "$ICON_SRC" --out "$BUILD/AppIcon.iconset/icon_${s}x${s}.png" >/dev/null
    d=$((s * 2))
    sips -z "$d" "$d" "$ICON_SRC" --out "$BUILD/AppIcon.iconset/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$BUILD/AppIcon.iconset" -o "$BUILD/AppIcon.icns"

echo "[3/4] 组装 App…"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BUILD/IPAInstaller" "$APP/Contents/MacOS/"
cp "$BUILD/AppIcon.icns" "$APP/Contents/Resources/"
cp Info.plist "$APP/Contents/"
printf 'APPL????' > "$APP/Contents/PkgInfo"

echo "[4/4] ad-hoc 签名…"
codesign -f -s - --deep "$APP"
codesign --verify --strict "$APP"

echo
echo "构建完成：$APP"
echo "直接运行：open \"$APP\""

if [ "${1:-}" = "--dmg" ]; then
    echo "打包 DMG…"
    rm -rf "$BUILD/dmg_stage"
    mkdir -p "$BUILD/dmg_stage"
    cp -R "$APP" "$BUILD/dmg_stage/"
    ln -s /Applications "$BUILD/dmg_stage/应用程序"
    hdiutil create -volname "IPA 安装链接" -srcfolder "$BUILD/dmg_stage" \
        -ov -format UDZO "$BUILD/IPA-Link.dmg" >/dev/null
    rm -rf "$BUILD/dmg_stage"
    echo "DMG：$BUILD/IPA-Link.dmg"
fi
