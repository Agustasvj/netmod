#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "This script must be run as root." >&2
    exit 1
fi

echo "Removing NetMod privileged system components..."

# Run recovery to clean up any active network modifications
if [[ -x /usr/local/libexec/netmod-tun-helper ]]; then
    /usr/local/libexec/netmod-tun-helper recover || true
    /usr/local/libexec/netmod-tun-helper clear-apt-proxy || true
    /usr/local/libexec/netmod-tun-helper clear-pip-proxy || true
fi

# Stop and disable services
systemctl stop netmod-service.service 2>/dev/null || true
systemctl disable netmod-service.service 2>/dev/null || true
systemctl disable netmod-recover.service 2>/dev/null || true

# Remove files
rm -f /etc/systemd/system/netmod-service.service
rm -f /etc/systemd/system/netmod-recover.service
rm -f /usr/share/polkit-1/actions/org.netmod.policy
rm -f /etc/polkit-1/rules.d/50-netmod.rules
rm -f /etc/sudoers.d/netmod
rm -f /usr/local/libexec/netmod-tun-helper
rm -f /usr/local/bin/tun2socks
rm -f /etc/apt/apt.conf.d/99netmod-proxy
rm -f /etc/apt/apt.conf.d/95netmod-bootstrap*
rm -f /etc/apt/apt.conf.d/*netmod*
rm -rf /run/netmod /var/lib/netmod

# Remove managed /etc/pip.conf and xdg pip.conf if present
for pf in /etc/pip.conf /etc/xdg/pip/pip.conf; do
    if [[ -f "$pf" ]] && grep -q "Managed by NetMod" "$pf" 2>/dev/null; then
        rm -f "$pf"
    fi
done

systemctl daemon-reload
echo "NetMod system components removed successfully."

