#!/bin/bash
# Regenerates the Safari ad-blocking list from rules/adblock/source.json, keeping only
# rules WebKit accepts (each compiled individually, then the whole list). ~40 s.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOL="$(mktemp -d)/adblock-clean"
swiftc -O "$ROOT/scripts/tools/AdblockClean.swift" -o "$TOOL"
"$TOOL" "$ROOT/rules/adblock/source.json" "$ROOT/endpoint/Apps/Config/adblock-rules.json"
