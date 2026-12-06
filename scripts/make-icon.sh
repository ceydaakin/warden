#!/usr/bin/env bash
# Renders app/Icon/warden.svg into app/Icon/Warden.icns (all macOS sizes).
# Needs rsvg-convert (brew install librsvg). Run after editing the SVG; the
# .icns is committed so app builds don't need rsvg.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SET="$(mktemp -d)/Warden.iconset"
mkdir -p "$SET"
for s in 16 32 128 256 512; do
  rsvg-convert -w $s -h $s "$ROOT/app/Icon/warden.svg" -o "$SET/icon_${s}x${s}.png"
  rsvg-convert -w $((s*2)) -h $((s*2)) "$ROOT/app/Icon/warden.svg" -o "$SET/icon_${s}x${s}@2x.png"
done
iconutil -c icns "$SET" -o "$ROOT/app/Icon/Warden.icns"
echo "$ROOT/app/Icon/Warden.icns"
