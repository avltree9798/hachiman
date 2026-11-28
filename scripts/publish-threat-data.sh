#!/bin/bash
# Publishes fresh signed threat data to the "intel" GitHub release; iPhones pick it up
# within ~6 hours. Needs: `threat_intel.py init` done once, `gh` signed in, and your
# free abuse.ch Auth-Key (https://auth.abuse.ch/) in the login keychain:
#
#   security add-generic-password -a "$USER" -s hachiman-abusech -w      # prompts; key never in argv/history
#
#   scripts/publish-threat-data.sh                  # publish now
#   scripts/publish-threat-data.sh --install-daily  # also publish every day at 05:17 (launchd, this Mac)
#   scripts/publish-threat-data.sh --uninstall-daily
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LABEL="uk.co.avltree9798.hachiman.intel-publish"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"

case "${1:-}" in
  --install-daily)
    mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
    cat > "$PLIST" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>$ROOT/scripts/publish-threat-data.sh</string></array>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>5</integer><key>Minute</key><integer>17</integer></dict>
  <key>EnvironmentVariables</key><dict><key>PATH</key><string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string></dict>
  <key>StandardOutPath</key><string>$HOME/Library/Logs/hachiman-intel.log</string>
  <key>StandardErrorPath</key><string>$HOME/Library/Logs/hachiman-intel.log</string>
</dict></plist>
PL
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
    launchctl bootstrap "gui/$(id -u)" "$PLIST"
    echo "Daily publishing installed (log: ~/Library/Logs/hachiman-intel.log)."
    ;;
  --uninstall-daily)
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
    rm -f "$PLIST"
    echo "Daily publishing removed."
    exit 0
    ;;
esac

KEY="$(security find-generic-password -a "$USER" -s hachiman-abusech -w 2>/dev/null)" || {
  echo "No abuse.ch Auth-Key in the keychain. Add it with:" >&2
  echo "  security add-generic-password -a \"\$USER\" -s hachiman-abusech -w" >&2
  exit 1
}
ABUSECH_AUTH_KEY="$KEY" exec "$ROOT/cloud/.venv/bin/python" "$ROOT/scripts/threat_intel.py" publish
