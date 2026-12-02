#!/usr/bin/env bash
set -euo pipefail

# Run as root on the SSH server: sudo ./server-setup.sh SSH_USERNAME [SERVER_TUN_IP] [CLIENT_TUN_IP]
if [[ ${EUID} -ne 0 ]]; then echo 'Run with sudo.' >&2; exit 1; fi
SSH_USER="${1:-}"
SERVER_IP="${2:-10.77.0.1}"
CLIENT_IP="${3:-10.77.0.2}"
if [[ ! "$SSH_USER" =~ ^[a-zA-Z_][a-zA-Z0-9_-]*\$?$ ]]; then echo 'Invalid SSH username.' >&2; exit 2; fi
id "$SSH_USER" >/dev/null 2>&1 || { echo "SSH user does not exist: $SSH_USER" >&2; exit 2; }
python3 - "$SERVER_IP" "$CLIENT_IP" <<'PY'
import ipaddress,sys
a,b=(ipaddress.IPv4Address(v) for v in sys.argv[1:])
if a == b: raise SystemExit('Server and client tunnel IPs must differ.')
net=ipaddress.ip_network(f'{a}/30', strict=False)
if b not in net or a not in net: raise SystemExit('Server and client TUN addresses must belong to the same /30 subnet.')
if a in (net.network_address, net.broadcast_address) or b in (net.network_address, net.broadcast_address): raise SystemExit('TUN addresses must be usable host addresses, not network/broadcast addresses.')
PY

export DEBIAN_FRONTEND=noninteractive
BACKUP_DIR="/var/backups/netmod-server-setup-$(date +%Y%m%d-%H%M%S)"
for existing in /etc/ssh/sshd_config.d/00-netmod-tunnel.conf /etc/default/netmod-tunnel \
                /usr/local/sbin/netmod-tun-up /etc/sudoers.d/netmod-tunnel \
                /etc/sysctl.d/90-netmod-tunnel.conf; do
  if [[ -e "$existing" ]]; then
    mkdir -p "$BACKUP_DIR"
    cp -a "$existing" "$BACKUP_DIR/$(basename "$existing")"
  fi
done
apt-get update
apt-get install -y openssh-server iproute2 iptables sudo

install -d -m 0755 /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/00-netmod-tunnel.conf <<EOF
# Managed by NetMod. Restrict layer-3 TUN forwarding to this SSH account.
Match User $SSH_USER
    PermitTunnel point-to-point
Match all
EOF
sshd -t
sshd -T -C "user=$SSH_USER,host=localhost,addr=127.0.0.1" | grep -q '^permittunnel point-to-point$' || {
  echo 'Effective sshd configuration does not enable PermitTunnel for this user.' >&2; exit 1;
}
systemctl reload ssh 2>/dev/null || systemctl reload sshd

install -d -m 0755 /etc/default
cat > /etc/default/netmod-tunnel <<EOF
# Managed by NetMod
NETMOD_TUN_IF=tun0
NETMOD_TUN_SERVER_IP=$SERVER_IP
NETMOD_TUN_CLIENT_IP=$CLIENT_IP
NETMOD_TUN_NETWORK=$(python3 - "$SERVER_IP" "$CLIENT_IP" <<'PY'
import ipaddress,sys
print(ipaddress.ip_network(f'{sys.argv[1]}/30', strict=False))
PY
)
EOF
chmod 0644 /etc/default/netmod-tunnel

cat > /usr/local/sbin/netmod-tun-up <<'UP'
#!/usr/bin/env bash
# Managed by NetMod
set -euo pipefail
source /etc/default/netmod-tunnel
IP=/usr/sbin/ip
IPTABLES=/usr/sbin/iptables
[[ -c /dev/net/tun ]] || { echo '/dev/net/tun missing' >&2; exit 1; }
[[ -x "$IP" && -x "$IPTABLES" ]] || { echo 'iproute2/iptables missing' >&2; exit 1; }
WAN_IF=$("$IP" -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1);exit}}')
[[ -n "$WAN_IF" ]] || { echo 'Could not determine server internet interface' >&2; exit 1; }
"$IP" -4 address replace "$NETMOD_TUN_SERVER_IP/32" peer "$NETMOD_TUN_CLIENT_IP" dev "$NETMOD_TUN_IF"
"$IP" link set dev "$NETMOD_TUN_IF" mtu 1400 up
sysctl -w net.ipv4.ip_forward=1 >/dev/null
"$IPTABLES" -C FORWARD -i "$NETMOD_TUN_IF" -o "$WAN_IF" -s "$NETMOD_TUN_CLIENT_IP/32" -j ACCEPT 2>/dev/null || \
  "$IPTABLES" -I FORWARD 1 -i "$NETMOD_TUN_IF" -o "$WAN_IF" -s "$NETMOD_TUN_CLIENT_IP/32" -j ACCEPT
"$IPTABLES" -C FORWARD -i "$WAN_IF" -o "$NETMOD_TUN_IF" -d "$NETMOD_TUN_CLIENT_IP/32" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
  "$IPTABLES" -I FORWARD 1 -i "$WAN_IF" -o "$NETMOD_TUN_IF" -d "$NETMOD_TUN_CLIENT_IP/32" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
"$IPTABLES" -t nat -C POSTROUTING -s "$NETMOD_TUN_NETWORK" -o "$WAN_IF" -j MASQUERADE 2>/dev/null || \
  "$IPTABLES" -t nat -A POSTROUTING -s "$NETMOD_TUN_NETWORK" -o "$WAN_IF" -j MASQUERADE
echo NETMOD_TUN_READY
UP
chmod 0755 /usr/local/sbin/netmod-tun-up

install -d -m 0755 /etc/sudoers.d
printf '# Managed by NetMod\n%s ALL=(root) NOPASSWD: /usr/local/sbin/netmod-tun-up\n' "$SSH_USER" > /etc/sudoers.d/netmod-tunnel
chmod 0440 /etc/sudoers.d/netmod-tunnel
visudo -cf /etc/sudoers.d/netmod-tunnel

cat > /etc/sysctl.d/90-netmod-tunnel.conf <<'EOF'
# Managed by NetMod
net.ipv4.ip_forward=1
EOF
sysctl --system >/dev/null

echo
printf 'NetMod TUN server configured. SSH user: %s\n' "$SSH_USER"
printf 'Server TUN IP: %s; client TUN IP: %s; tunnel interface: tun0\n' "$SERVER_IP" "$CLIENT_IP"
printf 'Ensure the server firewall permits SSH and forwarded traffic.\n'
if [[ -d "${BACKUP_DIR:-}" ]]; then printf 'Previous files backed up to: %s\n' "$BACKUP_DIR"; fi
printf 'Check effective setting: sshd -T -C \"user=%s,host=localhost,addr=127.0.0.1\" | grep permittunnel\n' "$SSH_USER"
