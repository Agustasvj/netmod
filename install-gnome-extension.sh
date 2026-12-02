#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UUID='netmod-speed@local'
DEST="$HOME/.local/share/gnome-shell/extensions/$UUID"
mkdir -p "$DEST"
cp "$ROOT/gnome-extension/metadata.json" "$ROOT/gnome-extension/extension.js" "$DEST/"
if command -v gnome-extensions >/dev/null; then
  gnome-extensions enable "$UUID" || true
  echo 'Extension installed/enabled. If it does not appear, log out and back in, then run: gnome-extensions enable netmod-speed@local'
else
  echo 'GNOME Extensions CLI not found. Extension files installed; enable it with GNOME Extensions.'
fi
