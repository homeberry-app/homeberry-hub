#!/bin/sh
# Build a standalone macOS Homeberry Hub.app menu bar bundle and drag-to-Applications .dmg.
set -eu

cd "$(dirname "$0")/.."

VERSION=$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)
ARCH=$(uname -m)
TARGET="${1:-${ARCH}-apple-darwin}"
HUB_BIN="${2:-target/${TARGET}/release/homeberry-hub}"

if [ ! -x "$HUB_BIN" ]; then
    echo "Building homeberry-hub (${TARGET})..."
    cargo build --release --locked --target "$TARGET"
    HUB_BIN="target/${TARGET}/release/homeberry-hub"
fi

OUT_DIR="target/hub-packages"
mkdir -p "$OUT_DIR"

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT HUP INT TERM

APP_DIR="$STAGE/Homeberry Hub.app"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

echo "Compiling native macOS Menu Bar wrapper..."
swiftc \
    -O \
    -parse-as-library \
    -target "${ARCH}-apple-macos14.0" \
    -framework SwiftUI \
    -framework AppKit \
    -o "$APP_DIR/Contents/MacOS/HomeberryHubApp" \
    desktop/macos/HomeberryHubMenu.swift

cp "$HUB_BIN" "$APP_DIR/Contents/MacOS/homeberry-hub"
chmod 755 "$APP_DIR/Contents/MacOS/homeberry-hub" "$APP_DIR/Contents/MacOS/HomeberryHubApp"

if [ -f assets/AppIcon.png ] && command -v iconutil >/dev/null 2>&1; then
    ICONSET="$STAGE/AppIcon.iconset"
    mkdir -p "$ICONSET"
    for size in 16 32 64 128 256 512; do
        sips -z "$size" "$size" assets/AppIcon.png --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
        double=$((size * 2))
        sips -z "$double" "$double" assets/AppIcon.png --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
    done
    iconutil -c icns "$ICONSET" -o "$APP_DIR/Contents/Resources/AppIcon.icns"
fi

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>Homeberry Hub</string>
    <key>CFBundleExecutable</key>
    <string>HomeberryHubApp</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>net.prismworkspace.HomeberryHub</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Homeberry Hub</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSLocalNetworkUsageDescription</key>
    <string>Homeberry Hub discovers and syncs encrypted household data with your devices on your local network.</string>
</dict>
</plist>
EOF

SIGN_ID="${CODESIGN_IDENTITY:--}"
if [ "$SIGN_ID" = "-" ]; then
    codesign --force --deep --sign - "$APP_DIR"
else
    codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$APP_DIR/Contents/MacOS/homeberry-hub"
    codesign --force --options runtime --timestamp --sign "$SIGN_ID" "$APP_DIR/Contents/MacOS/HomeberryHubApp"
    codesign --force --deep --options runtime --timestamp --sign "$SIGN_ID" "$APP_DIR"
fi
codesign --verify --deep --strict "$APP_DIR"

DMG_STAGE="$STAGE/dmg"
mkdir -p "$DMG_STAGE"
cp -R "$APP_DIR" "$DMG_STAGE/"
ln -s /Applications "$DMG_STAGE/Applications"

DMG_OUT="$OUT_DIR/Homeberry-Hub-${VERSION}-macos-${ARCH}.dmg"
rm -f "$DMG_OUT"
hdiutil create \
    -volname "Homeberry Hub" \
    -srcfolder "$DMG_STAGE" \
    -ov \
    -format UDZO \
    "$DMG_OUT" >/dev/null

if [ "$SIGN_ID" != "-" ]; then
    codesign --force --timestamp --sign "$SIGN_ID" "$DMG_OUT"
    if [ -n "${APPLE_ID:-}" ] && [ -n "${APPLE_TEAM_ID:-}" ] && [ -n "${APPLE_APP_SPECIFIC_PASSWORD:-}" ]; then
        echo "Submitting ${DMG_OUT} to Apple Notarization service..."
        xcrun notarytool submit "$DMG_OUT" \
            --apple-id "$APPLE_ID" \
            --team-id "$APPLE_TEAM_ID" \
            --password "$APPLE_APP_SPECIFIC_PASSWORD" \
            --wait
        xcrun stapler staple "$DMG_OUT"
        xcrun stapler validate "$DMG_OUT"
        echo "Notarized and stapled: $DMG_OUT"
    fi
fi

rm -rf "$OUT_DIR/Homeberry Hub.app"
cp -R "$APP_DIR" "$OUT_DIR/Homeberry Hub.app"

shasum -a 256 "$DMG_OUT"
echo "Built: $DMG_OUT"
