#!/bin/bash
# Puts your Mac signing certificate (and only it) into the GitHub "release"
# environment secrets used by .github/workflows/release-macos-agent.yml.
#
#   scripts/set-release-signing-secret.sh ["Apple Development: Your Name (XXXXXXXXXX)"]
#
# macOS can only export every identity at once, so this exports them into a
# private temp folder, keeps only the named certificate and its key, re-packs it
# with a fresh random password, stores both as secrets (read from stdin, never
# argv), and deletes the temp folder. macOS asks you to allow the export.
set -euo pipefail
umask 077
REPO="${HACHIMAN_REPO:-avltree9798/hachiman}"
NAME="${1:-$(security find-identity -v -p codesigning | sed -n 's/.*"\(Apple Development: [^"]*\)".*/\1/p;s/.*"\(Developer ID Application: [^"]*\)".*/\1/p' | head -1)}"
[ -n "$NAME" ] || { echo "no Apple Development / Developer ID identity found" >&2; exit 69; }
# Several certificates can share a name (renewed or expired ones): take the SHA-1 of the
# one the keychain reports as a valid code-signing identity, i.e. the one codesign uses.
SHA1="$(security find-identity -v -p codesigning | grep -F "\"$NAME\"" | awk '{print $2}' | head -1)"
[[ "$SHA1" =~ ^[0-9A-F]{40}$ ]] || { echo "couldn't find the valid identity's fingerprint" >&2; exit 69; }
echo "Certificate: $NAME ($SHA1)"
W="$(mktemp -d)"
trap 'rm -rf "$W"' EXIT
export P1 P2
P1="$(openssl rand -hex 24)"; P2="$(openssl rand -hex 24)"
security export -k "$HOME/Library/Keychains/login.keychain-db" -t identities -f pkcs12 -P "$P1" -o "$W/all.p12"
openssl pkcs12 -in "$W/all.p12" -passin env:P1 -nodes -legacy -out "$W/all.pem" 2>/dev/null \
  || openssl pkcs12 -in "$W/all.p12" -passin env:P1 -nodes -out "$W/all.pem"
python3 - "$W" "$NAME" "$SHA1" <<'PY'
import re, subprocess, sys
w, name, sha1 = sys.argv[1], sys.argv[2], sys.argv[3]
blocks = re.findall(r"(Bag Attributes.*?-----END [A-Z ]+-----)", open(f"{w}/all.pem").read(), re.S)
def attr(b, k):
    m = re.search(rf"{k}: (.+)", b)
    return m.group(1).strip() if m else None
def fingerprint(b):
    pem = b[b.index("-----BEGIN"):]
    out = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha1"], input=pem.encode(), capture_output=True).stdout.decode()
    return out.split("=", 1)[-1].strip().replace(":", "").upper()
certs = [b for b in blocks if "CERTIFICATE-----" in b and attr(b, "friendlyName") == name and fingerprint(b) == sha1]
if len(certs) != 1:
    sys.exit(f"expected exactly one certificate {name!r} with fingerprint {sha1}, found {len(certs)}")
kid = attr(certs[0], "localKeyID")
keys = [b for b in blocks if "PRIVATE KEY-----" in b and attr(b, "localKeyID") == kid]
if len(keys) != 1:
    sys.exit("couldn't find the private key for that certificate")
open(f"{w}/cert.pem", "w").write(certs[0][certs[0].index("-----BEGIN"):] + "\n")
open(f"{w}/key.pem", "w").write(keys[0][keys[0].index("-----BEGIN"):] + "\n")
PY
# Legacy encryption: what macOS's `security import` on the runner accepts.
openssl pkcs12 -export -legacy -in "$W/cert.pem" -inkey "$W/key.pem" -name "$NAME" -passout env:P2 -out "$W/one.p12" 2>/dev/null \
  || openssl pkcs12 -export -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 -in "$W/cert.pem" -inkey "$W/key.pem" -name "$NAME" -passout env:P2 -out "$W/one.p12"
[ "$(openssl pkcs12 -in "$W/one.p12" -passin env:P2 -nokeys -legacy 2>/dev/null | grep -c 'BEGIN CERTIFICATE')" = "1" ] \
  || { echo "re-packed file doesn't hold exactly one certificate" >&2; exit 70; }
base64 -i "$W/one.p12" | gh secret set MACOS_SIGNING_CERT_P12 --repo "$REPO" --env release
printf '%s' "$P2" | gh secret set MACOS_SIGNING_CERT_PASSWORD --repo "$REPO" --env release
echo "Stored MACOS_SIGNING_CERT_P12 and MACOS_SIGNING_CERT_PASSWORD in $REPO (environment: release)."
