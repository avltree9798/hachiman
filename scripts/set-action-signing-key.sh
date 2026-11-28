#!/bin/bash
# Generates the response-action signing key and stores it ONLY as the Worker
# secret ACTION_SIGNING_KEY. The key is never printed, written to disk, or put
# in D1. Devices pin the matching public key on first use.
#
#   scripts/set-action-signing-key.sh
#
# Rotating it later means devices must re-pin (re-enrol), so run this once.
set -euo pipefail
cd "$(dirname "$0")/../cloud"
export PATH="/opt/homebrew/opt/node@26/bin:$PATH"
python3 -c 'import os, base64, sys; sys.stdout.write(base64.b64encode(os.urandom(32)).decode())' \
  | npx wrangler secret put ACTION_SIGNING_KEY
echo "Done. Response actions are enabled once the Worker picks up the secret (immediately)."
