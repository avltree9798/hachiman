#!/bin/bash
# Builds and signs Hachiman.app (with the network-isolation filter, and the ES
# sensor once Apple has granted your team the Endpoint Security entitlement).
# Xcode creates/updates the App IDs and development profiles on your developer
# account (-allowProvisioningUpdates), so run this yourself:
#
#   scripts/build-macos-app.sh W6RB25ZNB7            # without the ES entitlement (now)
#   scripts/build-macos-app.sh W6RB25ZNB7 --with-es  # after Apple grants it
#
# Then: drag dist/macos/Hachiman.app to /Applications (system extensions only
# activate from there), open it, and follow Setup.
set -euo pipefail
TEAM="${1:?usage: build-macos-app.sh TEAM_ID [--with-es]}"
[[ "$TEAM" =~ ^[A-Z0-9]{10}$ ]] || { echo "invalid team id" >&2; exit 64; }
CONFIG="Release-NoES"
[ "${2:-}" = "--with-es" ] && CONFIG="Release"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/endpoint"
xcodegen generate --spec project-macos.yml >/dev/null
DERIVED="$ROOT/dist/.derived-app"
xcodebuild -project HachimanApp.xcodeproj -scheme HachimanApp -configuration "$CONFIG" -destination 'generic/platform=macOS' \
  -derivedDataPath "$DERIVED" DEVELOPMENT_TEAM="$TEAM" CODE_SIGN_STYLE=Automatic -allowProvisioningUpdates \
  CURRENT_PROJECT_VERSION="$(date -u +%Y%m%d%H%M)" build | tail -3
APP="$DERIVED/Build/Products/$CONFIG/Hachiman.app"
codesign --verify --deep --strict "$APP"
mkdir -p "$ROOT/dist/macos"
rm -rf "$ROOT/dist/macos/Hachiman.app"
cp -R "$APP" "$ROOT/dist/macos/Hachiman.app"
echo "built: $ROOT/dist/macos/Hachiman.app ($CONFIG). Move it to /Applications, open it, then Setup › Enable network isolation."
