#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="$1"

if [[ $EUID -ne 0 ]]; then
    echo "This script must be run as root." >&2
    exit 1
fi

echo "Installing NetMod privileged system components..."

# Restrict the root daemon control socket to the dedicated netmod group.
if ! getent group netmod >/dev/null 2>&1; then
    groupadd --system netmod
fi
APP_UID="${PKEXEC_UID:-${SUDO_UID:-}}"
if [[ -n "$APP_UID" ]]; then
    APP_USER="$(getent passwd "$APP_UID" | cut -d: -f1)"
    if [[ -n "$APP_USER" ]]; then
        usermod -aG netmod "$APP_USER"
        echo "Added $APP_USER to the netmod group (log out and back in to activate membership)."
    fi
else
    echo "WARNING: Could not identify the desktop user. Add your login user to the netmod group manually."
fi

mkdir -p /usr/local/libexec /usr/local/bin /etc/systemd/system /etc/polkit-1/rules.d /usr/share/polkit-1/actions /etc/sudoers.d /var/lib/netmod /run/netmod

# Install privileged helper
install -o root -g root -m 0755 "$SRC_DIR/netmod/tun_helper.py" /usr/local/libexec/netmod-tun-helper

# Install tun2socks binary
if [[ -f "$SRC_DIR/bin/tun2socks" ]]; then
    install -o root -g root -m 0755 "$SRC_DIR/bin/tun2socks" /usr/local/bin/tun2socks
elif command -v tun2socks >/dev/null 2>&1; then
    echo "Existing tun2socks found at $(command -v tun2socks)"
fi

# Install Polkit policy and rule
install -o root -g root -m 0644 "$SRC_DIR/system/org.netmod.policy" /usr/share/polkit-1/actions/org.netmod.policy
install -o root -g root -m 0644 "$SRC_DIR/system/50-netmod.rules" /etc/polkit-1/rules.d/50-netmod.rules

# Install sudoers rule
install -o root -g root -m 0440 "$SRC_DIR/system/netmod.sudoers" /etc/sudoers.d/netmod

# Install systemd services
install -o root -g root -m 0644 "$SRC_DIR/system/netmod-service.service" /etc/systemd/system/netmod-service.service
install -o root -g root -m 0644 "$SRC_DIR/system/netmod-recover.service" /etc/systemd/system/netmod-recover.service

# Clean up legacy or invalid-extension apt proxy files
rm -f /etc/apt/apt.conf.d/95netmod-bootstrap* /etc/apt/apt.conf.d/99netmod-proxy* /var/lib/netmod/proxy-config-backup.json

# Setup state directories
chmod 0700 /var/lib/netmod
chmod 0755 /run/netmod 2>/dev/null || true

# Reload systemd and start services
systemctl daemon-reload
systemctl enable netmod-recover.service >/dev/null 2>&1 || true
systemctl enable netmod-service.service >/dev/null 2>&1 || true
systemctl restart netmod-service.service >/dev/null 2>&1 || true

echo "NetMod privileged components installed successfully."

