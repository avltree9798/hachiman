#!/bin/bash
# Release-workflow upload: sends the packed release to the console, authenticated
# with this job's GitHub OIDC token (no Cloudflare credential in GitHub). The
# console accepts it only from this repository's release workflow, in the
# "release" environment, for the tag naming this version. Releases are immutable.
#
#   scripts/upload-macos-agent-ci.sh VERSION CONSOLE_URL
set -euo pipefail
VERSION="${1:?usage: upload-macos-agent-ci.sh VERSION CONSOLE_URL}"
CONSOLE="${2:?usage: upload-macos-agent-ci.sh VERSION CONSOLE_URL}"
[[ "$VERSION" =~ ^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$ ]] || { echo "version must be MAJOR.MINOR.PATCH" >&2; exit 64; }
[[ "$CONSOLE" =~ ^https://[a-z0-9.-]+$ ]] || { echo "console must be https://host" >&2; exit 64; }
: "${ACTIONS_ID_TOKEN_REQUEST_URL:?needs 'permissions: id-token: write'}"
OUT="$(cd "$(dirname "$0")/.." && pwd)/dist/release"
token() {
  curl -fsS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=hachiman-releases" \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["value"])'
}
put() {  # kind file content-type
  local code
  code="$(curl -sS -o /tmp/hm-upload.out -w '%{http_code}' -X PUT --data-binary "@$2" -H "Content-Type: $3" \
    -H "Authorization: Bearer $(token)" "$CONSOLE/api/v1/device/ci/agent-releases/$VERSION/$1")"
  [ "$code" = "201" ] || { echo "::error::$1 upload failed (HTTP $code): $(head -c 300 /tmp/hm-upload.out)"; exit 1; }
}
put archive "$OUT/hachiman-agent-$VERSION.tar.gz" application/gzip
put manifest "$OUT/hachiman-agent-$VERSION.json" application/json
echo "uploaded $VERSION. Register it in the console: Lists › Mac agent updates."
