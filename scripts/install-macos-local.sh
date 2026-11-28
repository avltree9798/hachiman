#!/bin/bash
# Installs the locally built Hachiman daemon + hachimanctl on THIS Mac.
# Build first (as you):   scripts/build-macos-local.sh W6RB25ZNB7
# Then install:           sudo scripts/install-macos-local.sh
# Remove:                 sudo scripts/install-macos-local.sh --uninstall
#
# Layout (REQ-EPT-030: the daemon runs as a dedicated non-login, non-admin account
# and cannot modify its own binaries, rules or launchd job):
#   /Library/Application Support/Hachiman/bin/hachimand     root:wheel 0755
#   /Library/Application Support/Hachiman/rules/*.json      root:wheel 0644
#   /Library/Application Support/Hachiman/daemon/           _hachiman  0700  (private store + device credential)
#   /Library/Logs/Hachiman/                                 _hachiman  0750
#   /Library/LaunchDaemons/uk.co.avltree9798.hachiman.daemon.plist  root:wheel 0644
#   /usr/local/bin/hachimanctl                              root:wheel 0755
set -euo pipefail
umask 022

LABEL="uk.co.avltree9798.hachiman.daemon"
RESPONDER_LABEL="uk.co.avltree9798.hachiman.responder"
RESPONDER_PLIST="/Library/LaunchDaemons/$RESPONDER_LABEL.plist"
ACCOUNT="_hachiman"
BASE="/Library/Application Support/Hachiman"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
CTL="/usr/local/bin/hachimanctl"
LOGS="/Library/Logs/Hachiman"
SRC="$(cd "$(dirname "$0")/.." && pwd)/dist/macos"

[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 77; }

stop_job() {
  launchctl bootout "system/$LABEL" 2>/dev/null || true
  launchctl bootout "system/$RESPONDER_LABEL" 2>/dev/null || true
}

if [ "${1:-}" = "--uninstall" ]; then
  stop_job
  rm -f "$PLIST" "$RESPONDER_PLIST" "$CTL" "$BASE/shell-allowed"
  rm -rf "$BASE/bin" "$BASE/rules"
  echo "Removed the daemon, CLI and launchd job."
  echo "Kept (contains the device credential and local evidence): $BASE/daemon and $LOGS"
  echo "Delete them yourself if you also want those gone, and revoke the device in the console."
  exit 0
fi

# 1. Verify the build output is exactly what build-macos-local.sh produced and signed.
[ -d "$SRC" ] && [ ! -L "$SRC" ] || { echo "missing $SRC: run scripts/build-macos-local.sh first" >&2; exit 66; }
(cd "$SRC" && /usr/bin/shasum -a 256 -c SHA256SUMS >/dev/null) || { echo "dist/macos does not match SHA256SUMS" >&2; exit 65; }
TEAM="$(codesign -dv "$SRC/hachimand" 2>&1 | sed -n 's/^TeamIdentifier=//p')"
[[ "$TEAM" =~ ^[A-Z0-9]{10}$ ]] || { echo "hachimand is not signed with a team identity" >&2; exit 65; }
for pair in "hachimand:uk.co.avltree9798.hachiman.daemon" "hachimanctl:uk.co.avltree9798.hachiman.ctl" "hachiman-responder:uk.co.avltree9798.hachiman.responder"; do
  f="${pair%%:*}"; id="${pair#*:}"
  codesign --verify --strict -R="anchor apple generic and identifier \"$id\" and certificate leaf[subject.OU] = \"$TEAM\"" "$SRC/$f" \
    || { echo "$f failed signature verification" >&2; exit 65; }
done

# 2. Service account: hidden, no shell, no home, not in admin.
if ! dscl . -read "/Groups/$ACCOUNT" >/dev/null 2>&1; then
  gid=""
  for c in $(seq 260 499); do dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx "$c" || { gid=$c; break; }; done
  [ -n "$gid" ] || { echo "no free system GID" >&2; exit 71; }
  dscl . -create "/Groups/$ACCOUNT" PrimaryGroupID "$gid"
  dscl . -create "/Groups/$ACCOUNT" RealName "Hachiman daemon"
fi
GID="$(dscl . -read "/Groups/$ACCOUNT" PrimaryGroupID | awk '{print $2}')"
if ! dscl . -read "/Users/$ACCOUNT" >/dev/null 2>&1; then
  uid=""
  for c in $(seq 260 499); do dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx "$c" || { uid=$c; break; }; done
  [ -n "$uid" ] || { echo "no free system UID" >&2; exit 71; }
  dscl . -create "/Users/$ACCOUNT" UniqueID "$uid"
  dscl . -create "/Users/$ACCOUNT" PrimaryGroupID "$GID"
  dscl . -create "/Users/$ACCOUNT" UserShell /usr/bin/false
  dscl . -create "/Users/$ACCOUNT" NFSHomeDirectory /var/empty
  dscl . -create "/Users/$ACCOUNT" RealName "Hachiman daemon"
  dscl . -create "/Users/$ACCOUNT" IsHidden 1
  dscl . -create "/Users/$ACCOUNT" Password '*'
fi
if dsmemberutil checkmembership -U "$ACCOUNT" -G admin 2>/dev/null | grep -q "is a member"; then
  echo "$ACCOUNT must not be an admin; refusing to continue" >&2; exit 77
fi

# 3. Files. Existing symlinks at any destination are removed, never followed.
stop_job
for d in "$BASE" "$BASE/bin" "$BASE/rules"; do
  [ -L "$d" ] && rm -f "$d"
  install -d -o root -g wheel -m 0755 "$d"
done
for d in "$BASE/daemon" "$LOGS"; do
  [ -L "$d" ] && rm -f "$d"
done
install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0700 "$BASE/daemon"
install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0750 "$LOGS"
install -d -o root -g wheel -m 0755 /usr/local/bin
rm -f "$BASE/bin/hachimand" "$BASE/bin/hachiman-responder" "$BASE/rules/endpoint-rules.json" "$CTL" "$PLIST" "$RESPONDER_PLIST"
install -o root -g wheel -m 0755 "$SRC/hachimand" "$BASE/bin/hachimand"
install -o root -g wheel -m 0644 "$SRC/endpoint-rules.json" "$BASE/rules/endpoint-rules.json"
install -o root -g wheel -m 0755 "$SRC/hachimanctl" "$CTL"
install -o root -g wheel -m 0644 "$SRC/$LABEL.plist" "$PLIST"
install -o root -g wheel -m 0755 "$SRC/hachiman-responder" "$BASE/bin/hachiman-responder"
install -o root -g wheel -m 0644 "$SRC/$RESPONDER_LABEL.plist" "$RESPONDER_PLIST"
plutil -lint "$PLIST" >/dev/null
plutil -lint "$RESPONDER_PLIST" >/dev/null

# 4. Start.
launchctl bootstrap system "$RESPONDER_PLIST"   # on-demand: launchd starts it when the daemon connects
launchctl bootstrap system "$PLIST"
launchctl enable "system/$LABEL"
launchctl kickstart -k "system/$LABEL"
sleep 1
launchctl print "system/$LABEL" | grep -E "^\s*(state|pid) =" || true
echo
echo "Installed. Next, as yourself (an admin user):"
echo "  hachimanctl status"
echo "  hachimanctl fleet configure --base-url https://hachiman.avltree9798.co.uk"
echo "  hachimanctl fleet enrol --token-file -     # paste the console token, then Ctrl-D"
echo "Optional, to let console admins open a recorded live shell on this Mac:"
echo "  sudo hachimanctl shell allow"
