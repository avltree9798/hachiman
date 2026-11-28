#!/bin/bash
# Uploads a packed release to the private R2 bucket. Releases are immutable: an
# existing version is never overwritten (bump the version instead).
# Needs CLOUDFLARE_API_TOKEN (R2 write on hachiman-releases) and CLOUDFLARE_ACCOUNT_ID,
# or a logged-in wrangler.
#
#   scripts/upload-macos-agent.sh VERSION
set -euo pipefail
VERSION="${1:?usage: upload-macos-agent.sh VERSION}"
[[ "$VERSION" =~ ^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$ ]] || { echo "version must be MAJOR.MINOR.PATCH" >&2; exit 64; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUCKET="hachiman-releases"
OUT="$ROOT/dist/release"
cd "$ROOT/cloud"
[ -d node_modules ] || npm ci --silent
W() { npx --no-install wrangler "$@"; }
if W r2 object get "$BUCKET/agent/hachiman-agent-$VERSION.json" --remote --pipe >/dev/null 2>&1; then
  echo "version $VERSION is already in $BUCKET; releases are immutable, bump the version" >&2
  exit 73
fi
# Archive first, manifest last: the console only offers a version once its manifest exists.
W r2 object put "$BUCKET/agent/hachiman-agent-$VERSION.tar.gz" --file "$OUT/hachiman-agent-$VERSION.tar.gz" \
  --content-type application/gzip --remote
W r2 object put "$BUCKET/agent/hachiman-agent-$VERSION.json" --file "$OUT/hachiman-agent-$VERSION.json" \
  --content-type application/json --remote
echo "uploaded $VERSION to $BUCKET. Register it in the console: Lists › Mac agent updates."
