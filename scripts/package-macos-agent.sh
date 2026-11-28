#!/bin/bash
# Packs a built, signed agent (dist/macos) into the release files Macs update from:
#   dist/release/hachiman-agent-VERSION.tar.gz   exactly the four agent files
#   dist/release/hachiman-agent-VERSION.json     {"version","sha256","size","commit","built_at"}
# and checks every binary's signature and embedded version first.
#
#   scripts/package-macos-agent.sh TEAM_ID VERSION
set -euo pipefail
TEAM="${1:?usage: package-macos-agent.sh TEAM_ID VERSION}"
VERSION="${2:?usage: package-macos-agent.sh TEAM_ID VERSION}"
[[ "$TEAM" =~ ^[A-Z0-9]{10}$ ]] || { echo "invalid team id" >&2; exit 64; }
[[ "$VERSION" =~ ^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$ ]] || { echo "version must be MAJOR.MINOR.PATCH" >&2; exit 64; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/dist/macos"
OUT="$ROOT/dist/release"

# The same checks each Mac makes before installing, so a bad build never gets uploaded.
for pair in "hachimand:uk.co.avltree9798.hachiman.daemon" "hachimanctl:uk.co.avltree9798.hachiman.ctl" "hachiman-responder:uk.co.avltree9798.hachiman.responder"; do
  f="${pair%%:*}"; id="${pair#*:}"
  codesign --verify --strict -R="anchor apple generic and identifier \"$id\" and certificate leaf[subject.OU] = \"$TEAM\"" "$SRC/$f" \
    || { echo "$f is not signed by team $TEAM as $id" >&2; exit 65; }
  launchctl plist __TEXT,__info_plist "$SRC/$f" | grep -q "\"CFBundleShortVersionString\" = \"$VERSION\";" \
    || { echo "$f is not version $VERSION" >&2; exit 65; }
done
RULES_SHA="$(/usr/bin/shasum -a 256 "$SRC/endpoint-rules.json" | cut -d' ' -f1)"
launchctl plist __TEXT,__info_plist "$SRC/hachimand" | grep -q "\"HachimanRulesSHA256\" = \"$RULES_SHA\";" \
  || { echo "endpoint-rules.json doesn't match the hash hachimand pins" >&2; exit 65; }

mkdir -p "$OUT"
ASSET="$OUT/hachiman-agent-$VERSION.tar.gz"
rm -f "$ASSET"
COPYFILE_DISABLE=1 /usr/bin/tar -czf "$ASSET" -C "$SRC" hachimand hachimanctl hachiman-responder endpoint-rules.json
SHA="$(/usr/bin/shasum -a 256 "$ASSET" | cut -d' ' -f1)"
SIZE="$(/usr/bin/stat -f %z "$ASSET")"
COMMIT="$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
printf '{"version":"%s","sha256":"%s","size":%s,"commit":"%s","built_at":"%s"}\n' \
  "$VERSION" "$SHA" "$SIZE" "$COMMIT" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$OUT/hachiman-agent-$VERSION.json"
echo "packed $ASSET ($SIZE bytes, sha256 $SHA)"
