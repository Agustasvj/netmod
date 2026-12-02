#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP="$HOME/.local/share/netmod"

echo "=== Uninstalling NetMod ==="

# Uninstall privileged components
if [[ -f "$ROOT/system/uninstall-system.sh" ]] && command -v pkexec >/dev/null 2>&1; then
    pkexec "$ROOT/system/uninstall-system.sh" || true
elif [[ -f "$APP/system/uninstall-system.sh" ]] && command -v pkexec >/dev/null 2>&1; then
    pkexec "$APP/system/uninstall-system.sh" || true
fi

# Reset desktop proxy and session environment
if command -v gsettings >/dev/null 2>&1; then
    gsettings set org.gnome.system.proxy mode "'none'" || true
    for child in http https socks ftp; do
        gsettings set org.gnome.system.proxy.$child host "''" || true
        gsettings set org.gnome.system.proxy.$child port 0 || true
    done
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl --user unset-environment HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY FTP_PROXY PIP_PROXY http_proxy https_proxy all_proxy no_proxy ftp_proxy pip_proxy || true
fi
if command -v dbus-update-activation-environment >/dev/null 2>&1; then
    dbus-update-activation-environment --systemd HTTP_PROXY= HTTPS_PROXY= ALL_PROXY= NO_PROXY= FTP_PROXY= PIP_PROXY= http_proxy= https_proxy= all_proxy= no_proxy= ftp_proxy= pip_proxy= || true
fi

# Remove application files and desktop entry
rm -rf "$APP"
rm -rf "$HOME/.config/netmod"
rm -f "$HOME/.local/share/applications/netmod.desktop"
rm -f "$HOME/.local/share/icons/hicolor/scalable/apps/netmod.svg"
rm -f "/run/user/$UID/netmod-gui.sock"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$HOME/.local/share/applications" || true
fi

echo "=== NetMod Uninstalled Cleanly ==="

