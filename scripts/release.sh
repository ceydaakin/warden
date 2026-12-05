#!/usr/bin/env bash
# Builds the app, publishes a GitHub release and updates the Homebrew cask in
# ceydaakin/homebrew-tap. Used by CI on a v* tag and by hand.
# Usage: scripts/release.sh v0.1.0
set -euo pipefail

TAG="${1:?usage: release.sh vX.Y.Z}"
VERSION="${TAG#v}"
REPO="ceydaakin/warden"
TAP="ceydaakin/homebrew-tap"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

go -C "$ROOT" test ./...
ZIP="$("$ROOT/scripts/build-app.sh" "$TAG" | tail -1)"
SHA="$(shasum -a 256 "$ZIP" | cut -d' ' -f1)"

gh release create "$TAG" "$ZIP" --repo "$REPO" --title "$TAG" --generate-notes

CASK="$(sed -e "s/__VERSION__/$VERSION/" -e "s/__SHA256__/$SHA/" "$ROOT/scripts/warden.rb.tmpl")"
EXISTING_SHA="$(gh api "repos/$TAP/contents/Casks/warden.rb" --jq .sha 2>/dev/null || true)"
ARGS=(-X PUT "repos/$TAP/contents/Casks/warden.rb"
  -f message="warden $VERSION"
  -f content="$(printf '%s\n' "$CASK" | base64)")
if [ -n "$EXISTING_SHA" ]; then ARGS+=(-f sha="$EXISTING_SHA"); fi
gh api "${ARGS[@]}" --jq .commit.html_url
