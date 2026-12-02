#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP="$HOME/.local/share/netmod"
mkdir -p "$APP"

echo "=== Installing NetMod Dependencies ==="

# Install system dependencies
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip iproute2 openssh-client sshpass zenity nftables

# Setup virtual environment
if [[ ! -x "$APP/.venv/bin/python" ]]; then
    python3 -m venv "$APP/.venv"
fi

PIP=("$APP/.venv/bin/python" -m pip)
if [[ -n "${NETMOD_PIP_PROXY:-}" ]]; then
    PIP+=(--proxy "$NETMOD_PIP_PROXY")
fi

"${PIP[@]}" install --upgrade pip
"${PIP[@]}" install -r "$ROOT/requirements.txt"

echo ""
echo "NetMod dependencies installed successfully in $APP/.venv"
