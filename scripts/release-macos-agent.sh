#!/bin/bash
# Builds, signs and publishes a Mac agent release for self-update.
#
#   scripts/release-macos-agent.sh W6RB25ZNB7 1.1.0
#
# 1. Builds with your signing identity (as scripts/build-macos-local.sh does), stamping
#    the version into each binary's signed Info.plist.
# 2. Packs exactly hachimand, hachimanctl, hachiman-responder and endpoint-rules.json.
# 3. Uploads hachiman-agent-VERSION.tar.gz to the GitHub release agent-vVERSION.
# 4. Prints what to register in the console (Lists › Mac agent updates).
#
# Macs install it only if every binary is signed by this team, carries this version,
# is newer than what they run, and the archive matches the size and SHA-256 you register.
set -euo pipefail
TEAM="${1:?usage: release-macos-agent.sh TEAM_ID VERSION}"
VERSION="${2:?usage: release-macos-agent.sh TEAM_ID VERSION}"
[[ "$VERSION" =~ ^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$ ]] || { echo "version must be MAJOR.MINOR.PATCH" >&2; exit 64; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HACHIMAN_VERSION="$VERSION" "$ROOT/scripts/build-macos-local.sh" "$TEAM"

OUT="$ROOT/dist/release"
mkdir -p "$OUT"
ASSET="$OUT/hachiman-agent-$VERSION.tar.gz"
COPYFILE_DISABLE=1 /usr/bin/tar -czf "$ASSET" -C "$ROOT/dist/macos" hachimand hachimanctl hachiman-responder endpoint-rules.json
SHA="$(/usr/bin/shasum -a 256 "$ASSET" | cut -d' ' -f1)"
SIZE="$(/usr/bin/stat -f %z "$ASSET")"

REPO="$(cd "$ROOT" && gh repo view --json nameWithOwner -q .nameWithOwner)"
TAG="agent-v$VERSION"
gh release view "$TAG" >/dev/null 2>&1 || gh release create "$TAG" --title "Mac agent $VERSION" --latest=false \
  --notes "Hachiman Mac agent $VERSION. Installed by the agent's self-update after it verifies the code signatures."
gh release upload "$TAG" "$ASSET" --clobber

cat <<INFO

Register this release in the console (Lists › Mac agent updates):
  version  $VERSION
  url      https://github.com/$REPO/releases/download/$TAG/hachiman-agent-$VERSION.tar.gz
  sha256   $SHA
  size     $SIZE
INFO
