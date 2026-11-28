#!/bin/bash
# Builds and signs hachimand + hachimanctl for THIS Mac with an Apple Development
# identity. Runs as you (no sudo). Output: dist/macos/. Install with
# scripts/install-macos-local.sh (needs sudo).
#
#   scripts/build-macos-local.sh W6RB25ZNB7
set -euo pipefail
TEAM="${1:?usage: build-macos-local.sh TEAM_ID}"
[[ "$TEAM" =~ ^[A-Z0-9]{10}$ ]] || { echo "invalid team id" >&2; exit 64; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EP="$ROOT/endpoint"
OUT="$ROOT/dist/macos"

IDENTITY="$(security find-identity -v -p codesigning | awk -v t="$TEAM" '/"Apple Development: |"Developer ID Application: /{print $2; exit}')"
[ -n "$IDENTITY" ] || { echo "no Apple Development / Developer ID signing identity in your keychain" >&2; exit 69; }

mkdir -p "$EP/Config/Embedded/Local"
# Version: HACHIMAN_VERSION if set (scripts/release-macos-agent.sh), else the one in Config/Embedded.
VERSION="${HACHIMAN_VERSION:-$(/usr/bin/plutil -extract CFBundleShortVersionString raw "$EP/Config/Embedded/daemon-Info.plist")}"
[[ "$VERSION" =~ ^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$ ]] || { echo "invalid version $VERSION" >&2; exit 64; }
for n in daemon cli responder; do
  /usr/bin/plutil -replace HachimanTeamID -string "$TEAM" -o "$EP/Config/Embedded/Local/$n-Info.plist" "$EP/Config/Embedded/$n-Info.plist"
  /usr/bin/plutil -replace CFBundleShortVersionString -string "$VERSION" "$EP/Config/Embedded/Local/$n-Info.plist"
done
# The daemon checks the installed rule bundle against this hash (tamper protection).
RULES_SHA="$(/usr/bin/shasum -a 256 "$ROOT/rules/dist/endpoint-rules.json" | cut -d' ' -f1)"
/usr/bin/plutil -insert HachimanRulesSHA256 -string "$RULES_SHA" "$EP/Config/Embedded/Local/daemon-Info.plist"

# The Info.plists are linker inputs SwiftPM doesn't track: force a relink so a new
# version or team ID always lands in the binaries (checked again after signing).
touch "$EP/Sources/HachimanDaemon/main.swift" "$EP/Sources/HachimanCLI/main.swift" "$EP/Sources/HachimanResponder/main.swift"
(cd "$EP" && swift build -c release --product hachimand && swift build -c release --product hachimanctl \
  && swift build -c release --product hachiman-responder)
BIN="$(cd "$EP" && swift build -c release --show-bin-path)"

rm -rf "$OUT" && mkdir -p "$OUT"
cp "$BIN/hachimand" "$BIN/hachimanctl" "$BIN/hachiman-responder" "$OUT/"
sed "s/__TEAM__/$TEAM/g" "$EP/Installer/uk.co.avltree9798.hachiman.responder.plist.template" > "$OUT/uk.co.avltree9798.hachiman.responder.plist"
plutil -lint "$OUT/uk.co.avltree9798.hachiman.responder.plist" >/dev/null
cp "$ROOT/rules/dist/endpoint-rules.json" "$EP/Installer/uk.co.avltree9798.hachiman.daemon.plist" "$OUT/"

codesign --force --options runtime --timestamp=none -s "$IDENTITY" -i uk.co.avltree9798.hachiman.daemon "$OUT/hachimand"
codesign --force --options runtime --timestamp=none -s "$IDENTITY" -i uk.co.avltree9798.hachiman.ctl "$OUT/hachimanctl"
codesign --force --options runtime --timestamp=none -s "$IDENTITY" -i uk.co.avltree9798.hachiman.responder "$OUT/hachiman-responder"

# Each binary must satisfy exactly the requirement its peer pins.
for pair in "hachimand:uk.co.avltree9798.hachiman.daemon" "hachimanctl:uk.co.avltree9798.hachiman.ctl" "hachiman-responder:uk.co.avltree9798.hachiman.responder"; do
  f="${pair%%:*}"; id="${pair#*:}"
  codesign --verify --strict "$OUT/$f"
  codesign --verify -R="anchor apple generic and identifier \"$id\" and certificate leaf[subject.OU] = \"$TEAM\"" "$OUT/$f"
done
for f in hachimand hachimanctl hachiman-responder; do
  launchctl plist __TEXT,__info_plist "$OUT/$f" | grep -q "\"CFBundleShortVersionString\" = \"$VERSION\";" \
    || { echo "$f doesn't carry version $VERSION" >&2; exit 70; }
done
/usr/bin/shasum -a 256 "$OUT"/* > "$OUT/SHA256SUMS"
echo "built and verified: $OUT (version $VERSION)"
