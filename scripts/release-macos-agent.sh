#!/bin/bash
# Local release (same steps as .github/workflows/release-macos-agent.yml, signed with
# the identity in your keychain): build, pack, upload to R2.
#
#   scripts/release-macos-agent.sh W6RB25ZNB7 1.1.0
set -euo pipefail
TEAM="${1:?usage: release-macos-agent.sh TEAM_ID VERSION}"
VERSION="${2:?usage: release-macos-agent.sh TEAM_ID VERSION}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HACHIMAN_VERSION="$VERSION" "$ROOT/scripts/build-macos-local.sh" "$TEAM"
"$ROOT/scripts/package-macos-agent.sh" "$TEAM" "$VERSION"
"$ROOT/scripts/upload-macos-agent.sh" "$VERSION"
