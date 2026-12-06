#!/usr/bin/env bash
# Builds dist/Warden.app (menu bar app with the warden CLI inside) and
# dist/warden-<version>-macos.zip. Universal: arm64 + x86_64.
# Usage: scripts/build-app.sh [version]
set -euo pipefail

VERSION="${1:-dev}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
APP="$DIST/Warden.app"

rm -rf "$APP" "$DIST"/warden-*-macos.zip
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

# CLI: one binary per arch, joined with lipo.
for arch in arm64 amd64; do
  CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -C "$ROOT" -trimpath \
    -ldflags "-s -w -X main.version=$VERSION" -o "$DIST/warden-$arch" ./cmd/warden
done
lipo -create -output "$APP/Contents/Resources/warden" "$DIST/warden-arm64" "$DIST/warden-amd64"
rm "$DIST/warden-arm64" "$DIST/warden-amd64"

# App: SwiftPM builds both arches in one go.
SWIFT_ARGS=(--package-path "$ROOT/app" -c release --arch arm64 --arch x86_64)
swift build "${SWIFT_ARGS[@]}"
cp "$(swift build "${SWIFT_ARGS[@]}" --show-bin-path)/WardenBar" "$APP/Contents/MacOS/Warden"

cp "$ROOT/app/Icon/Warden.icns" "$APP/Contents/Resources/Warden.icns"

PLIST_VERSION="${VERSION#v}"
cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Warden</string>
  <key>CFBundleDisplayName</key><string>Warden</string>
  <key>CFBundleIdentifier</key><string>io.github.ceydaakin.warden.app</string>
  <key>CFBundleExecutable</key><string>Warden</string>
  <key>CFBundleIconFile</key><string>Warden</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$PLIST_VERSION</string>
  <key>CFBundleVersion</key><string>$PLIST_VERSION</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF

# Ad-hoc signature: required to run on Apple Silicon. Not notarized (see README).
codesign --force --sign - "$APP/Contents/Resources/warden"
codesign --force --sign - "$APP"

(cd "$DIST" && ditto -c -k --keepParent Warden.app "warden-$VERSION-macos.zip")
echo "$DIST/warden-$VERSION-macos.zip"
