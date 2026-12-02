#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP="$HOME/.local/share/netmod"

echo "=== Installing NetMod 2.3.2 for Pop!_OS ==="

mkdir -p "$APP" "$HOME/.local/share/applications" "$HOME/.local/share/icons/hicolor/scalable/apps"

# Copy project files
cp -a "$ROOT/netmod" "$ROOT/assets" "$ROOT/bin" "$ROOT/system" "$ROOT/requirements.txt" "$ROOT/run.sh" "$ROOT/setup-deps.sh" "$ROOT/VERSION" "$APP/"
chmod +x "$APP/run.sh" "$APP/setup-deps.sh" "$APP/bin/tun2socks" "$APP/netmod/tun_helper.py" "$APP/system/install-system.sh" "$APP/system/uninstall-system.sh"

# Install privileged components using pkexec (single administrator approval during install)
if command -v pkexec >/dev/null 2>&1; then
    echo "Configuring privileged helper, systemd services, and Polkit rules..."
    pkexec "$APP/system/install-system.sh" "$APP"
else
    echo "Warning: pkexec not found. Run 'sudo $APP/system/install-system.sh $APP' manually." >&2
fi

# Install Desktop Entry
cat > "$HOME/.local/share/applications/netmod.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=NetMod
Comment=System-Wide SSH Tunnel & Proxy Manager
Exec=$APP/run.sh
TryExec=$APP/run.sh
Path=$APP
Icon=netmod
Terminal=false
Categories=Network;Utility;
StartupNotify=true
StartupWMClass=NetMod
EOF

# Install icon
cp "$ROOT/assets/netmod.svg" "$HOME/.local/share/icons/hicolor/scalable/apps/netmod.svg"
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$HOME/.local/share/applications" || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f "$HOME/.local/share/icons/hicolor" || true
fi

echo ""
echo "=== NetMod 2.3.2 Installed Successfully ==="
echo "Launch NetMod from your Applications menu or run: ~/.local/share/netmod/run.sh"
echo "If Python dependencies are missing, run: ~/.local/share/netmod/setup-deps.sh"
