#!/usr/bin/env python3
"""
NetMod 2.3.2: System-Wide SSH Tunnel & Proxy Manager for Pop!_OS.
Supports:
- TLS/SSL-wrapped SSH connections with configurable SNI
- Decoupled TLS SNI and Certificate Hostname Verification
- 8-Stage non-destructive Connection Testing
- System-wide TUN routing via SSH Dynamic SOCKS + tun2socks
- Native OpenSSH point-to-point TUN (optional)
- Desktop GNOME, APT, and pip proxy management
- Secure password storage in desktop keyring
- Single-instance launcher IPC

Fixes (2.3.2) - connection stability:
- SSH re-key stall: paramiko forced a re-key after 512 MiB and could deadlock the whole
  session ("Key-exchange timed out"); the threshold is now 64 GiB.
- Real liveness checking: keepalives now require a server reply; a silent server is
  detected in ~45 s instead of hanging for minutes.
- Seamless reconnect: the local SOCKS listener stays up while SSH reconnects, so new
  connections wait for the tunnel instead of failing instantly; retries for 10 minutes
  with fast first retry instead of giving up after 10 attempts.
- DNS now reuses pooled channels instead of opening one SSH channel per lookup.
- Half-closed relays no longer leak channels; listen backlog raised.
- Every drop is logged with its cause, plus per-minute session statistics.

Fixes (2.3.1):
- Connection drops during large downloads: larger relay buffers, socket tuning,
  aggressive TCP keepalive, longer client timeout on established connections.
- Auto-reconnect failure: tun_manual_stop guard correctly scoped; reconnect
  waits briefly before first retry so TIME_WAIT clears; _reconnecting flag
  reset before returning to allow future reconnects after exhaustion.
- UI redesigned after netmod.jpeg inspo: left sidebar icon nav, right main panel
  with big connect orb, bandwidth chart, session data, uptime, security cards.
"""

from __future__ import annotations

import atexit
import base64
import ipaddress
import hashlib
import hmac
import json
import logging
import os
import re
import select
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from pathlib import Path
from urllib.parse import urlsplit

from PySide6.QtCore import Qt, QTimer, Signal, QObject, QThread, QPointF, QRectF, QSize
from PySide6.QtGui import (
    QAction, QIcon, QFont, QColor, QPainter, QPen, QBrush, QPainterPath,
    QLinearGradient, QPolygonF
)
from shiboken6 import isValid
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QGridLayout, QLabel, QPushButton, QLineEdit, QTextEdit, QTabWidget,
    QComboBox, QSpinBox, QCheckBox, QGroupBox, QFormLayout, QListWidget,
    QMessageBox, QSplitter, QFrame, QSystemTrayIcon, QMenu, QInputDialog,
    QScrollArea, QDialog, QTableWidget, QTableWidgetItem, QHeaderView,
    QStackedWidget, QSizePolicy
)
import psutil
import paramiko

try:
    from netcore import DnsTcpPool, LivenessMonitor, TlsBridge, apply_transport_limits, describe_transport_death
except ImportError:  # imported as a package (tests)
    from netmod.netcore import DnsTcpPool, LivenessMonitor, TlsBridge, apply_transport_limits, describe_transport_death

try:
    import keyring
except Exception:
    keyring = None

APP_NAME = 'NetMod'
APP_VERSION = '2.3.2'
APP_DIR = Path.home() / '.config' / 'netmod'
CONFIG_FILE = APP_DIR / 'config.json'
LOG_FILE = APP_DIR / 'netmod.log'
HELPER_BIN = Path('/usr/local/libexec/netmod-tun-helper')
HELPER_SOCKET = Path('/run/netmod/netmod.sock')

APP_DIR.mkdir(parents=True, exist_ok=True)
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(message)s'
)

DEFAULT_CONFIG = {
    'local_host': '127.0.0.1',
    'local_port': 10808,
    'proxy_type': 'Both (HTTP + SOCKS5)',
    'system_proxy_enabled': False,
    'server_profiles': [
        {
            'name': 'ListVPN UK3',
            'ssh_host': 'uk3.taskflowhub.org',
            'ssh_port': 443,
            'ssh_user': 'listvpn.net-mbuvi1',
            'ssh_host_key_fingerprint': '',
            'proxy_host': '',
            'proxy_port': 8080,
            'sni': '',
            'use_tls': False,
            'tls_to_ssh': True,
            'verify_tls': True,
            'cert_verify_mode': 'Destination SSH Host',
            'cert_verify_host': 'uk3.taskflowhub.org',
            'allow_insecure_tls': False,
            'payload': '',
            'connection_mode': 'System-wide TUN (SSH SOCKS + tun2socks)',
            'tun_local_ip': '10.77.0.2',
            'tun_peer_ip': '10.77.0.1',
            'tun_dns': '1.1.1.1',
            'tun_block_ipv6': True,
        }
    ],
    'selected_profile': 0,
    'upstream_host': '',
    'upstream_port': 8080,
    'upstream_mode': 'HTTP',
    'proxy_host': '',
    'proxy_port': 8080,
    'proxy_mode': 'HTTP CONNECT',
    'payload': 'CONNECT [ssh_host]:[ssh_port] HTTP/1.1\\r\\nHost: [ssh_host]:[ssh_port]\\r\\nProxy-Connection: Keep-Alive\\r\\n\\r\\n',
    'sni': '',
    'use_tls': False,
    'verify_tls': True,
    'ignore_hosts': ['localhost', '127.0.0.0/8', '::1'],
    'previous_gnome_proxy': None,
    'applied_gnome_proxy': None,
    'apt_proxy_enabled': False,
    'pip_proxy_enabled': False,
    'connection_mode': 'System-wide TUN (SSH SOCKS + tun2socks)',
    'tun_local_ip': '10.77.0.2',
    'tun_peer_ip': '10.77.0.1',
    'tun_dns': '1.1.1.1',
    'tun_block_ipv6': True,
}


def load_config():
    try:
        data = json.loads(CONFIG_FILE.read_text())
        merged = DEFAULT_CONFIG.copy()
        merged.update(data)
        if not merged.get('server_profiles'):
            merged['server_profiles'] = DEFAULT_CONFIG['server_profiles'].copy()
        return merged
    except Exception:
        return DEFAULT_CONFIG.copy()


def save_config(cfg):
    tmp = CONFIG_FILE.with_suffix('.tmp')
    tmp.write_text(json.dumps(cfg, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(CONFIG_FILE)


def run_gsettings(*args, check=True):
    if not shutil.which('gsettings'):
        raise RuntimeError('gsettings is unavailable. Install GNOME Settings tools (libglib2.0-bin).')
    p = subprocess.run(['gsettings', *args], text=True, capture_output=True)
    if check and p.returncode:
        raise RuntimeError((p.stderr or p.stdout).strip() or 'gsettings failed')
    return p.stdout.strip()


class GnomeProxy:
    SCHEMA = 'org.gnome.system.proxy'
    KEYS = {'mode': 's', 'autoconfig-url': 's', 'use-same-proxy': 'b'}
    CHILDREN = {
        'http': {'host': 's', 'port': 'i', 'enabled': 'b', 'authentication-user': 's', 'authentication-password': 's', 'use-authentication': 'b'},
        'https': {'host': 's', 'port': 'i'},
        'ftp': {'host': 's', 'port': 'i'},
        'socks': {'host': 's', 'port': 'i'},
    }

    @staticmethod
    def get(schema, key, typ):
        raw = run_gsettings('get', schema, key)
        if typ == 's':
            return raw[1:-1].replace("\\'", "'") if raw.startswith("'") else raw.strip('"')
        if typ == 'i':
            return int(raw)
        if typ == 'b':
            return raw.lower() == 'true'
        return raw

    @classmethod
    def snapshot(cls):
        snap = {'root': {}, 'children': {}, 'user_environment': {}, 'process_environment': {}}
        env_names = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'FTP_PROXY', 'PIP_PROXY',
                     'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy', 'ftp_proxy', 'pip_proxy']
        snap['process_environment'] = {k: os.environ[k] for k in env_names if k in os.environ}
        try:
            envout = subprocess.run(['systemctl', '--user', 'show-environment'], text=True, capture_output=True, timeout=3).stdout
            for line in envout.splitlines():
                if '=' in line:
                    k, v = line.split('=', 1)
                    if k.lower() in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy', 'ftp_proxy', 'pip_proxy'):
                        snap['user_environment'][k] = v
        except Exception:
            pass
        for k, t in cls.KEYS.items():
            try:
                snap['root'][k] = cls.get(cls.SCHEMA, k, t)
            except Exception:
                pass
        for child, keys in cls.CHILDREN.items():
            snap['children'][child] = {}
            schema = cls.SCHEMA + '.' + child
            for k, t in keys.items():
                try:
                    snap['children'][child][k] = cls.get(schema, k, t)
                except Exception:
                    pass
        return snap

    @classmethod
    def apply(cls, host, port, mode='HTTP'):
        host = host.strip()
        if not host:
            raise RuntimeError('Enter a proxy hostname or IP address first.')
        port = int(port)
        if not 1 <= port <= 65535:
            raise RuntimeError('Proxy port must be between 1 and 65535.')
        snap = cls.snapshot()
        try:
            run_gsettings('set', cls.SCHEMA, 'mode', "'manual'")
            run_gsettings('set', cls.SCHEMA, 'autoconfig-url', "''")
            run_gsettings('set', cls.SCHEMA, 'use-same-proxy', 'true' if mode == 'HTTP' else 'false')
            for child in ('http', 'https', 'socks', 'ftp'):
                schema = cls.SCHEMA + '.' + child
                run_gsettings('set', schema, 'host', "''")
                run_gsettings('set', schema, 'port', '0')
            if mode in ('HTTP', 'Both (HTTP + SOCKS5)'):
                for child in ('http', 'https'):
                    schema = cls.SCHEMA + '.' + child
                    run_gsettings('set', schema, 'host', f"'{host}'")
                    run_gsettings('set', schema, 'port', str(port))
            if mode == 'HTTPS':
                schema = cls.SCHEMA + '.https'
                run_gsettings('set', schema, 'host', f"'{host}'")
                run_gsettings('set', schema, 'port', str(port))
            if mode in ('SOCKS5', 'Both (HTTP + SOCKS5)'):
                schema = cls.SCHEMA + '.socks'
                run_gsettings('set', schema, 'host', f"'{host}'")
                run_gsettings('set', schema, 'port', str(port))
            for key, value in (('use-authentication', 'false'), ('authentication-user', "''"), ('authentication-password', "''")):
                run_gsettings('set', cls.SCHEMA + '.http', key, value)
            scheme = 'socks5h' if mode == 'SOCKS5' else ('https' if mode == 'HTTPS' else 'http')
            all_proxy_scheme = 'socks5h' if mode == 'Both (HTTP + SOCKS5)' else scheme
            env = {
                'HTTP_PROXY': f'{scheme}://{host}:{port}',
                'HTTPS_PROXY': f'{scheme}://{host}:{port}',
                'ALL_PROXY': f'{all_proxy_scheme}://{host}:{port}',
                'http_proxy': f'{scheme}://{host}:{port}',
                'https_proxy': f'{scheme}://{host}:{port}',
                'all_proxy': f'{all_proxy_scheme}://{host}:{port}'
            }
            try:
                subprocess.run(['systemctl', '--user', 'set-environment', *[f'{k}={v}' for k, v in env.items()]], check=True, capture_output=True, timeout=5)
                os.environ.update(env)
                if shutil.which('dbus-update-activation-environment'):
                    subprocess.run(['dbus-update-activation-environment', '--systemd', *env.keys()], check=False, capture_output=True, timeout=5)
            except Exception as e:
                logging.warning('Could not publish proxy environment: %s', e)
            return snap
        except Exception:
            try:
                cls.restore(snap)
            except Exception:
                pass
            raise

    @classmethod
    def disable(cls):
        run_gsettings('set', cls.SCHEMA, 'mode', "'none'")
        names = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'FTP_PROXY', 'PIP_PROXY',
                 'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy', 'ftp_proxy', 'pip_proxy']
        try:
            subprocess.run(['systemctl', '--user', 'unset-environment', *names], check=False, capture_output=True, timeout=5)
            if shutil.which('dbus-update-activation-environment'):
                subprocess.run(['dbus-update-activation-environment', *[f'{k}=' for k in names]], check=False, capture_output=True, timeout=5)
        except Exception:
            pass
        for key in names:
            os.environ.pop(key, None)

    @classmethod
    def restore(cls, snap):
        if not snap:
            return
        for k, v in snap.get('root', {}).items():
            typ = cls.KEYS[k]
            value = ('true' if v else 'false') if typ == 'b' else (str(v) if typ == 'i' else f"'{v}'")
            run_gsettings('set', cls.SCHEMA, k, value)
        for child, values in snap.get('children', {}).items():
            schema = cls.SCHEMA + '.' + child
            for k, v in values.items():
                typ = cls.CHILDREN[child][k]
                value = ('true' if v else 'false') if typ == 'b' else (str(v) if typ == 'i' else f"'{v}'")
                run_gsettings('set', schema, k, value)


def verify_peer_certificate_hostname(cert: dict, expected_hostname: str) -> None:
    san = cert.get('subjectAltName', ())
    dns_names = [v for k, v in san if k == 'DNS']
    ip_addrs = [v for k, v in san if k == 'IP Address']

    try:
        ip = ipaddress.ip_address(expected_hostname)
        if str(ip) in ip_addrs:
            return
    except ValueError:
        pass

    for pattern in dns_names:
        if ssl._dnsname_match(pattern, expected_hostname):
            return

    if not san:
        for sub in cert.get('subject', ()):
            for k, v in sub:
                if k == 'commonName':
                    if ssl._dnsname_match(v, expected_hostname):
                        return

    valid_list = dns_names or [v for sub in cert.get('subject', ()) for k, v in sub if k == 'commonName']
    raise ssl.SSLCertVerificationError(
        f"Certificate hostname mismatch: certificate is valid for {valid_list}, not '{expected_hostname}'."
    )


def resolve_endpoint_ip(host: str, profile: dict | None = None) -> str:
    """Resolve endpoint IP address with caching to survive reconnect when DNS is down."""
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        ip = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        if profile is not None:
            profile['_resolved_ip'] = ip
        return ip
    except Exception:
        if profile and profile.get('_resolved_ip'):
            return profile['_resolved_ip']
        raise


def _tune_socket(sock: socket.socket) -> None:
    """Apply socket settings allowing Linux kernel TCP window auto-tuning to operate smoothly."""
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        # Note: We purposely DO NOT set SO_RCVBUF / SO_SNDBUF manually here.
        # Overriding them disables Linux kernel TCP window auto-scaling (tcp_rmem/tcp_wmem),
        # causing buffer overflows, packet drops, and unstable UDP-like burst-stalls on downloads.
        if hasattr(socket, 'TCP_KEEPIDLE'):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 15)
        if hasattr(socket, 'TCP_KEEPINTVL'):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 5)
        if hasattr(socket, 'TCP_KEEPCNT'):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 5)
    except Exception:
        pass


def wrap_tls_stream(
    raw_socket: socket.socket,
    sni_hostname: str,
    verify_tls: bool = True,
    cert_verify_host: str | None = None,
    allow_insecure: bool = False
) -> tuple[ssl.SSLSocket, dict]:
    _tune_socket(raw_socket)

    details = {'sni': sni_hostname, 'cert_verify_host': cert_verify_host}

    if allow_insecure or not verify_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        except Exception:
            pass
        wrapped = ctx.wrap_socket(raw_socket, server_hostname=sni_hostname if sni_hostname else None)
        details['ca_verified'] = False
        details['hostname_verified'] = False
        details['version'] = wrapped.version()
        details['cipher'] = wrapped.cipher()[0] if wrapped.cipher() else 'unknown'
        return wrapped, details

    ctx = ssl.create_default_context()
    ctx.verify_mode = ssl.CERT_REQUIRED
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except Exception:
        pass

    target = cert_verify_host.strip() if cert_verify_host else sni_hostname.strip()

    if target == sni_hostname:
        ctx.check_hostname = True
        wrapped = ctx.wrap_socket(raw_socket, server_hostname=sni_hostname)
    else:
        ctx.check_hostname = False
        wrapped = ctx.wrap_socket(raw_socket, server_hostname=sni_hostname)
        peer_cert = wrapped.getpeercert()
        if not peer_cert:
            raise ssl.SSLCertVerificationError("No peer certificate was provided by the remote server.")
        verify_peer_certificate_hostname(peer_cert, target)

    details['ca_verified'] = True
    details['hostname_verified'] = True
    details['version'] = wrapped.version()
    details['cipher'] = wrapped.cipher()[0] if wrapped.cipher() else 'unknown'
    return wrapped, details


def ssh_key_fingerprint(remote_key) -> str:
    digest = hashlib.sha256(remote_key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def verify_ssh_host_key(profile: dict, remote_key, log_fn=None) -> str:
    actual = ssh_key_fingerprint(remote_key)
    expected = (profile.get("ssh_host_key_fingerprint") or "").strip()
    if expected:
        if not hmac.compare_digest(expected, actual):
            raise paramiko.SSHException(
                f"SSH host-key fingerprint mismatch. Expected {expected}; received {actual}. "
                "Do not continue unless the provider confirms the new key."
            )
        if log_fn:
            log_fn(f"SSH host key verified: {actual}")
    elif log_fn:
        log_fn(f"WARNING: SSH host key is NOT pinned. Observed fingerprint: {actual}")
    return actual


def open_transport(profile: dict, log_fn=None) -> paramiko.Transport:
    ssh_host = profile['ssh_host'].strip()
    ssh_port = int(profile.get('ssh_port', 22))
    proxy_host = profile.get('proxy_host', '').strip()
    proxy_port = int(profile.get('proxy_port') or 8080)
    timeout = 20

    # Resolve IP once and cache it in profile; during reconnect when TUN routes
    # are holding system DNS, using the cached IP avoids DNS deadlock.
    target_ip = resolve_endpoint_ip(ssh_host, profile)

    tls_to_ssh = profile.get('tls_to_ssh', False)
    use_tls_proxy = profile.get('use_tls', False)
    sni = profile.get('sni', '').strip() or ssh_host
    verify_tls = profile.get('verify_tls', True)
    allow_insecure = profile.get('allow_insecure_tls', False)

    cert_mode = profile.get('cert_verify_mode', 'Destination SSH Host')
    if cert_mode == 'SNI Host':
        cert_verify_host = sni
    elif cert_mode == 'Custom Hostname':
        cert_verify_host = profile.get('cert_verify_host', '').strip() or ssh_host
    else:
        cert_verify_host = ssh_host

    if tls_to_ssh and not proxy_host:
        if log_fn:
            log_fn(f"Connecting TCP to {target_ip}:{ssh_port} (for {ssh_host})...")
        raw = socket.create_connection((target_ip, ssh_port), timeout)
        _tune_socket(raw)
        if log_fn:
            log_fn(f"Establishing TLS handshake (SNI: '{sni}', verifying identity for '{cert_verify_host}')...")
        wrapped, info = wrap_tls_stream(
            raw,
            sni_hostname=sni,
            verify_tls=verify_tls,
            cert_verify_host=cert_verify_host,
            allow_insecure=allow_insecure
        )
        if log_fn:
            log_fn(f"TLS established: {info.get('version')} ({info.get('cipher')}); Verified={info.get('ca_verified')}.")
        bridge = None
        sock = wrapped
        if profile.get('use_tls_bridge', True):
            # One thread owns the SSLSocket; paramiko talks to a plain socketpair (thread-safe).
            bridge = TlsBridge(wrapped)
            sock = bridge.start()
        tr = paramiko.Transport(sock)
        tr._netmod_bridge = bridge
        # Note: Compression is set to False for maximum throughput and stability.
        # Software zlib decompression in Python pins CPU at 100% on high-speed downloads,
        # stalling SSH keepalive and dropping the connection.
        apply_transport_limits(tr)
        return tr

    if proxy_host:
        target_proxy_ip = resolve_endpoint_ip(proxy_host, profile)
        if log_fn:
            log_fn(f"Connecting TCP to upstream proxy {target_proxy_ip}:{proxy_port}...")
        raw = socket.create_connection((target_proxy_ip, proxy_port), timeout)
        _tune_socket(raw)
        if use_tls_proxy:
            proxy_sni = profile.get('sni', '').strip() or proxy_host
            if log_fn:
                log_fn(f"TLS handshake to proxy (SNI: '{proxy_sni}')...")
            raw, _ = wrap_tls_stream(raw, sni_hostname=proxy_sni, verify_tls=verify_tls, allow_insecure=allow_insecure)
        payload = profile.get('payload', '').replace('\\r\\n', '\r\n').replace('\\n', '\n')
        if not payload.strip():
            payload = f'CONNECT {ssh_host}:{ssh_port} HTTP/1.1\r\nHost: {ssh_host}:{ssh_port}\r\nProxy-Connection: Keep-Alive\r\n\r\n'
        payload = payload.replace('[ssh_host]', ssh_host).replace('[ssh_port]', str(ssh_port))
        raw.sendall(payload.encode())

        resp = b''
        while b'\r\n\r\n' not in resp and len(resp) < 65536:
            part = raw.recv(4096)
            if not part:
                break
            resp += part
        if not resp.startswith(b'HTTP/') or b' 200 ' not in resp.split(b'\r\n', 1)[0]:
            raise RuntimeError(f"Proxy rejected CONNECT: {resp.split(b'\\r\\n', 1)[0].decode(errors='replace')}")
        remainder = resp.split(b'\r\n\r\n', 1)[1]
        if remainder:
            raw = PrefixedSocket(raw, remainder)
        tr = paramiko.Transport(raw)
        apply_transport_limits(tr)
        return tr

    if log_fn:
        log_fn(f"Connecting direct TCP to SSH server {target_ip}:{ssh_port} (for {ssh_host})...")
    raw = socket.create_connection((target_ip, ssh_port), timeout)
    _tune_socket(raw)
    tr = paramiko.Transport(raw)
    apply_transport_limits(tr)
    return tr


class PrefixedSocket:
    def __init__(self, sock, prefix=b''):
        self.sock = sock
        self.prefix = bytearray(prefix)

    def recv(self, n):
        if self.prefix:
            out = bytes(self.prefix[:n])
            del self.prefix[:n]
            return out
        return self.sock.recv(n)

    def sendall(self, data):
        return self.sock.sendall(data)

    def settimeout(self, t):
        return self.sock.settimeout(t)

    def close(self):
        return self.sock.close()

    def fileno(self):
        return self.sock.fileno()

    def send(self, data):
        # paramiko's packetizer writes with send(), not sendall()
        return self.sock.send(data)

    def __getattr__(self, name):
        # getpeername / gettimeout / setsockopt / shutdown ... pass straight through
        return getattr(self.sock, name)


class TunnelServer:
    """Local SOCKS5 and HTTP CONNECT proxy server routed over SSH direct-tcpip channels.

    The listener outlives individual SSH sessions: when the session drops, new client
    connections wait (up to CHANNEL_WAIT seconds) for the replacement session instead of
    being refused, so a brief reconnect looks like a short stall rather than a failure.
    """
    HALF_CLOSE_LINGER = 30.0     # idle seconds allowed after the client finished sending
    MAX_PARALLEL_OPENS = 24      # cap simultaneous SSH channel-open requests
    CHANNEL_WAIT = 25.0          # how long a new connection waits for a reconnect

    def __init__(self, transport: paramiko.Transport | None, host='127.0.0.1', port=10808, block_ipv6=True):
        self.transport = transport
        self._transport_ready = threading.Event()
        if transport is not None:
            self._transport_ready.set()
        self._open_sem = threading.Semaphore(self.MAX_PARALLEL_OPENS)
        self._stats_lock = threading.Lock()
        self.stats = {'opened': 0, 'open_failed': 0, 'active': 0,
                      'dns_queries': 0, 'dns_cached': 0, 'udp_dropped': 0}
        self._dns_pool = DnsTcpPool(lambda dest: self._channel(dest, wait=5.0))
        self.host = host
        self.port = port
        self.block_ipv6 = block_ipv6
        self.server = None
        self.thread = None
        self._dns_cache = {}
        self._dns_cache_lock = threading.Lock()
        self._dns_sem = threading.Semaphore(16)

    @staticmethod
    def parse_dns_question(data: bytes):
        if len(data) < 12:
            return None
        idx = 12
        name_parts = []
        while idx < len(data):
            length = data[idx]
            idx += 1
            if length == 0:
                break
            if length > 63 or idx + length > len(data):
                return None
            name_parts.append(data[idx:idx+length].decode('ascii', errors='replace').lower())
            idx += length
        if idx + 4 > len(data):
            return None
        qtype = int.from_bytes(data[idx:idx+2], 'big')
        qclass = int.from_bytes(data[idx+2:idx+4], 'big')
        qname = '.'.join(name_parts)
        return (qname, qtype, qclass)

    @staticmethod
    def make_empty_dns_response(query: bytes) -> bytes:
        if len(query) < 12:
            return b''
        idx = 12
        while idx < len(query):
            length = query[idx]
            idx += 1
            if length == 0:
                break
            idx += length
        q_end = idx + 4
        if q_end > len(query):
            return b''
        header = query[:2] + b'\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00'
        return header + query[12:q_end]

    def _get_cached_dns(self, qname: str, qtype: int, query_bytes: bytes) -> bytes | None:
        key = (qname, qtype)
        now = time.monotonic()
        with self._dns_cache_lock:
            entry = self._dns_cache.get(key)
            if entry and now < entry[0]:
                return query_bytes[:2] + entry[1]
            elif entry:
                self._dns_cache.pop(key, None)
        return None

    def _set_cached_dns(self, qname: str, qtype: int, resp_bytes: bytes, ttl: float = 120.0):
        if len(resp_bytes) < 3:
            return
        key = (qname, qtype)
        payload = resp_bytes[2:]
        now = time.monotonic()
        with self._dns_cache_lock:
            if len(self._dns_cache) > 512:
                self._dns_cache = {k: v for k, v in self._dns_cache.items() if now < v[0]}
            self._dns_cache[key] = (now + ttl, payload)

    def start(self):
        owner = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                owner.handle_client(self.request)

        class ReusableServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
            request_queue_size = 256   # default of 5 drops SYNs when a page opens dozens of flows

        self.server = ReusableServer((self.host, self.port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def _bump(self, key: str, delta: int = 1) -> None:
        with self._stats_lock:
            self.stats[key] = self.stats.get(key, 0) + delta

    def stats_line(self) -> str:
        with self._stats_lock:
            s = dict(self.stats)
        return (f"channels active={s['active']} opened={s['opened']} failed={s['open_failed']} | "
                f"dns queries={s['dns_queries']} cached={s['dns_cached']} "
                f"pool-reused={self._dns_pool.reused} | non-DNS UDP dropped={s['udp_dropped']}")

    def set_transport(self, transport: paramiko.Transport) -> None:
        self.transport = transport
        self._transport_ready.set()

    def clear_transport(self) -> None:
        self._transport_ready.clear()
        self.transport = None

    def _channel(self, dest, wait: float | None = None):
        """Open a direct-tcpip channel, waiting briefly for a reconnect if the session is down."""
        deadline = time.monotonic() + (self.CHANNEL_WAIT if wait is None else wait)
        last_exc: Exception | None = None
        while True:
            tr = self.transport
            if tr is not None and tr.is_active():
                try:
                    with self._open_sem:
                        ch = tr.open_channel('direct-tcpip', dest, ('127.0.0.1', 0), timeout=15)
                    self._bump('opened')
                    return ch
                except paramiko.ChannelException:
                    # The server refused this particular destination; retrying will not help.
                    self._bump('open_failed')
                    raise
                except Exception as exc:
                    last_exc = exc
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._bump('open_failed')
                raise RuntimeError(f'SSH session unavailable: {last_exc or "reconnecting"}')
            self._transport_ready.wait(min(remaining, 0.5))
            time.sleep(0.1)

    def handle_client(self, client):
        # Short timeout only for the protocol handshake; cleared before data relay
        client.settimeout(20)
        try:
            first = client.recv(1)
            if not first:
                return
            if first == b'\x05':
                self.socks(client, first)
            else:
                self.http(client, first)
        except Exception:
            try:
                client.close()
            except Exception:
                pass

    @staticmethod
    def read_exact(sock, n):
        data = bytearray()
        while len(data) < n:
            part = sock.recv(n - len(data))
            if not part:
                raise EOFError('Client closed connection')
            data.extend(part)
        return bytes(data)

    def udp_associate(self, c, req):
        c.settimeout(None)
        atyp = req[3]
        if atyp == 1:
            _ = socket.inet_ntoa(self.read_exact(c, 4))
        elif atyp == 3:
            n = self.read_exact(c, 1)[0]
            _ = self.read_exact(c, n).decode('utf-8', errors='replace')
        elif atyp == 4:
            _ = socket.inet_ntop(socket.AF_INET6, self.read_exact(c, 16))
        _ = int.from_bytes(self.read_exact(c, 2), 'big')

        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.bind(('127.0.0.1', 0))
        _, udp_port = udp_sock.getsockname()

        c.sendall(b'\x05\x00\x00\x01\x7f\x00\x00\x01' + udp_port.to_bytes(2, 'big'))
        stop_event = threading.Event()

        def udp_listener():
            while not stop_event.is_set():
                try:
                    r, _, _ = select.select([udp_sock], [], [], 1)
                    if not r:
                        continue
                    packet, client_addr = udp_sock.recvfrom(65536)
                    if len(packet) < 10:
                        continue
                    patyp = packet[3]
                    idx = 4
                    if patyp == 1:
                        target_ip = socket.inet_ntoa(packet[idx:idx+4])
                        idx += 4
                    elif patyp == 3:
                        dlen = packet[idx]
                        idx += 1
                        target_ip = packet[idx:idx+dlen].decode('utf-8', errors='replace')
                        idx += dlen
                    elif patyp == 4:
                        target_ip = socket.inet_ntop(socket.AF_INET6, packet[idx:idx+16])
                        idx += 16
                    else:
                        continue
                    target_port = int.from_bytes(packet[idx:idx+2], 'big')
                    idx += 2
                    payload = packet[idx:]

                    if target_port == 53:
                        threading.Thread(
                            target=self._forward_dns_query,
                            args=(udp_sock, client_addr, target_ip, payload),
                            daemon=True
                        ).start()
                    else:
                        # SSH can only carry TCP. QUIC (UDP/443) etc. is rejected earlier by the
                        # firewall rule installed by the helper; this counts anything that slips by.
                        self._bump('udp_dropped')
                except Exception:
                    break
            try:
                udp_sock.close()
            except Exception:
                pass

        threading.Thread(target=udp_listener, daemon=True).start()

        try:
            while True:
                buf = c.recv(1024)
                if not buf:
                    break
        except Exception:
            pass
        finally:
            stop_event.set()
            try:
                udp_sock.close()
            except Exception:
                pass

    def _forward_dns_query(self, udp_sock, client_addr, dns_server, query_bytes):
        if len(query_bytes) < 12:
            return

        parsed = self.parse_dns_question(query_bytes)
        if not parsed:
            return
        qname, qtype, qclass = parsed

        if qtype == 28 and self.block_ipv6:
            empty_resp = self.make_empty_dns_response(query_bytes)
            if empty_resp:
                try:
                    ip_bytes = socket.inet_aton(dns_server)
                    header = b'\x00\x00\x00\x01' + ip_bytes + (53).to_bytes(2, 'big')
                    udp_sock.sendto(header + empty_resp, client_addr)
                    return
                except Exception:
                    pass

        cached = self._get_cached_dns(qname, qtype, query_bytes)
        if cached:
            self._bump('dns_cached')
            try:
                ip_bytes = socket.inet_aton(dns_server)
                header = b'\x00\x00\x00\x01' + ip_bytes + (53).to_bytes(2, 'big')
                udp_sock.sendto(header + cached, client_addr)
                return
            except Exception:
                pass

        if not self._dns_sem.acquire(timeout=5.0):
            return

        try:
            resp_bytes = self._dns_pool.query((dns_server, 53), query_bytes, timeout=5.0)
            self._set_cached_dns(qname, qtype, resp_bytes, ttl=120.0)
            self._bump('dns_queries')
            try:
                ip_bytes = socket.inet_aton(dns_server)
                header = b'\x00\x00\x00\x01' + ip_bytes + (53).to_bytes(2, 'big')
            except Exception:
                try:
                    ip_bytes = socket.inet_pton(socket.AF_INET6, dns_server)
                    header = b'\x00\x00\x00\x04' + ip_bytes + (53).to_bytes(2, 'big')
                except Exception:
                    header = b'\x00\x00\x00\x01' + socket.inet_aton('1.1.1.1') + (53).to_bytes(2, 'big')
            udp_sock.sendto(header + resp_bytes, client_addr)
        except Exception:
            pass
        finally:
            self._dns_sem.release()

    def socks(self, c, first):
        head = first + self.read_exact(c, 1)
        methods = self.read_exact(c, head[1])
        if b'\x00' not in methods:
            c.sendall(b'\x05\xff')
            return
        c.sendall(b'\x05\x00')
        req = self.read_exact(c, 4)
        if len(req) < 4:
            return
        if req[1] == 3:
            self.udp_associate(c, req)
            return
        if req[1] != 1:
            return
        atyp = req[3]
        if atyp == 1:
            host = socket.inet_ntoa(self.read_exact(c, 4))
        elif atyp == 3:
            n = self.read_exact(c, 1)[0]
            host = self.read_exact(c, n).decode('utf-8', errors='replace')
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, self.read_exact(c, 16))
        else:
            return
        port = int.from_bytes(self.read_exact(c, 2), 'big')
        try:
            ch = self._channel((host, port))
        except Exception:
            c.sendall(b'\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00')
            return
        c.sendall(b'\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00')
        # Clear timeout before relay — large downloads must not time out
        c.settimeout(None)
        ch.settimeout(None)
        self.relay(c, ch)

    def http(self, c, first):
        data = first
        while b'\r\n\r\n' not in data and len(data) < 65536:
            part = c.recv(4096)
            if not part:
                return
            data += part
        line = data.split(b'\r\n', 1)[0].decode(errors='replace')
        bits = line.split()
        if len(bits) < 2:
            return
        if bits[0].upper() == 'CONNECT':
            target = bits[1]
            if ':' not in target:
                return
            host, port = target.rsplit(':', 1)
            try:
                ch = self._channel((host.strip('[]'), int(port)))
            except Exception:
                c.sendall(b'HTTP/1.1 502 Bad Gateway\r\n\r\n')
                return
            c.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
            c.settimeout(None)
            ch.settimeout(None)
            self.relay(c, ch)
        else:
            host = None
            for ln in data.split(b'\r\n'):
                if ln.lower().startswith(b'host:'):
                    host = ln.split(b':', 1)[1].strip().decode()
                    break
            if not host:
                return
            h, p = (host.rsplit(':', 1) if ':' in host else (host, '80'))
            try:
                ch = self._channel((h, int(p)))
            except Exception:
                return
            parts = bits[1]
            if parts.startswith('http://'):
                u = urlsplit(parts)
                bits[1] = u.path or '/'
                if u.query:
                    bits[1] += '?' + u.query
                data = data.replace(parts.encode(), bits[1].encode(), 1)
            ch.sendall(data)
            c.settimeout(None)
            ch.settimeout(None)
            self.relay(c, ch)

    def relay(self, a, b):
        """
        Bidirectional relay with half-close support.

        The download direction (remote -> client) decides when the flow is over. If the
        client side finishes or resets first and the remote never closes its half, the
        relay is torn down after HALF_CLOSE_LINGER idle seconds so channels do not leak.
        """
        done = threading.Event()
        state = {'last': time.monotonic(), 'up_done': False}

        def forward(src, dst, is_upload):
            try:
                while not done.is_set():
                    data = src.recv(65536)
                    if not data:
                        break
                    state['last'] = time.monotonic()
                    dst.sendall(data)
            except Exception:
                pass
            finally:
                if is_upload:
                    state['up_done'] = True
                try:
                    if hasattr(dst, 'shutdown_write'):
                        dst.shutdown_write()
                    elif hasattr(dst, 'shutdown'):
                        dst.shutdown(socket.SHUT_WR)
                except Exception:
                    pass
                if not is_upload:
                    done.set()

        t1 = threading.Thread(target=forward, args=(a, b, True), daemon=True)   # client -> remote
        t2 = threading.Thread(target=forward, args=(b, a, False), daemon=True)  # remote -> client
        self._bump('active')
        try:
            t1.start()
            t2.start()
            while t2.is_alive():
                t2.join(1.0)
                if state['up_done'] and time.monotonic() - state['last'] > self.HALF_CLOSE_LINGER:
                    break
            done.set()
            t1.join(timeout=1.0)
        finally:
            self._bump('active', -1)
            for sck in (a, b):
                try:
                    if hasattr(sck, 'shutdown'):
                        sck.shutdown(socket.SHUT_RDWR)
                except Exception:
                    pass
                try:
                    sck.close()
                except Exception:
                    pass

    def stop(self):
        try:
            self._dns_pool.close()
        except Exception:
            pass
        if self.server:
            try:
                self.server.shutdown()
                self.server.server_close()
            except Exception:
                pass
            self.server = None


class TunHelperClient:
    @classmethod
    def call_daemon(cls, payload: dict) -> dict | None:
        if not HELPER_SOCKET.exists():
            return None
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(3)
            s.connect(str(HELPER_SOCKET))
            s.sendall(json.dumps(payload).encode() + b'\n')
            res = s.recv(4096)
            s.close()
            return json.loads(res.decode())
        except Exception:
            return None

    @classmethod
    def set_apt_proxy(cls, host: str, port: int):
        resp = cls.call_daemon({'action': 'set_apt_proxy', 'host': host, 'port': port})
        if resp and resp.get('ok'):
            return
        cmd = ['sudo', '-n', str(HELPER_BIN), 'set-apt-proxy', host, str(port)]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            cmd = ['pkexec', str(HELPER_BIN), 'set-apt-proxy', host, str(port)]
            res = subprocess.run(cmd, capture_output=True, text=True, check=True)

    @classmethod
    def clear_apt_proxy(cls):
        resp = cls.call_daemon({'action': 'clear_apt_proxy'})
        if resp and resp.get('ok'):
            return
        cmd = ['sudo', '-n', str(HELPER_BIN), 'clear-apt-proxy']
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            cmd = ['pkexec', str(HELPER_BIN), 'clear-apt-proxy']
            subprocess.run(cmd, capture_output=True, text=True, check=False)

    @classmethod
    def set_pip_proxy(cls, host: str, port: int, scheme: str = 'http'):
        resp = cls.call_daemon({'action': 'set_pip_proxy', 'host': host, 'port': port, 'scheme': scheme})
        if resp and resp.get('ok'):
            return
        cmd = ['sudo', '-n', str(HELPER_BIN), 'set-pip-proxy', host, str(port), scheme]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            cmd = ['pkexec', str(HELPER_BIN), 'set-pip-proxy', host, str(port), scheme]
            subprocess.run(cmd, capture_output=True, text=True, check=True)

    @classmethod
    def clear_pip_proxy(cls):
        resp = cls.call_daemon({'action': 'clear_pip_proxy'})
        if resp and resp.get('ok'):
            return
        cmd = ['sudo', '-n', str(HELPER_BIN), 'clear-pip-proxy']
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            cmd = ['pkexec', str(HELPER_BIN), 'clear-pip-proxy']
            subprocess.run(cmd, capture_output=True, text=True, check=False)

    @classmethod
    def stop_tunnel(cls):
        resp = cls.call_daemon({'action': 'stop'})
        if resp and resp.get('ok'):
            return
        cmd = ['sudo', '-n', str(HELPER_BIN), 'stop']
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            subprocess.run(['pkexec', str(HELPER_BIN), 'stop'], capture_output=True, text=True, check=False)


class Signals(QObject):
    log = Signal(str)
    status = Signal(str)
    connected = Signal(bool)
    tun_exited = Signal(str)
    route = Signal(str)
    test_result = Signal(dict)
    request_disconnect = Signal()
    uptime_tick = Signal(int)   # seconds elapsed


# ─── UI Components ────────────────────────────────────────────────────────────

class BandwidthChart(QWidget):
    """Live sparkline chart showing download/upload bandwidth history."""
    MAX_SAMPLES = 60

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(90)
        self._down: deque[float] = deque([0.0] * self.MAX_SAMPLES, maxlen=self.MAX_SAMPLES)
        self._up: deque[float] = deque([0.0] * self.MAX_SAMPLES, maxlen=self.MAX_SAMPLES)

    def push(self, down: float, up: float):
        self._down.append(down)
        self._up.append(up)
        self.update()

    def _draw_line(self, painter: QPainter, samples, color: QColor, w: int, h: int, pad: int):
        mx = max(max(samples, default=1), 1)
        pts = []
        for i, v in enumerate(samples):
            x = pad + (i / (len(samples) - 1)) * (w - pad * 2)
            y = h - pad - (v / mx) * (h - pad * 2)
            pts.append(QPointF(x, y))
        if len(pts) < 2:
            return
        path = QPainterPath()
        path.moveTo(pts[0])
        for p in pts[1:]:
            path.lineTo(p)
        # Fill gradient under line
        fill = QPainterPath(path)
        fill.lineTo(QPointF(pts[-1].x(), h - pad))
        fill.lineTo(QPointF(pts[0].x(), h - pad))
        fill.closeSubpath()
        grad = QLinearGradient(0, 0, 0, h)
        c0 = QColor(color)
        c0.setAlpha(60)
        c1 = QColor(color)
        c1.setAlpha(0)
        grad.setColorAt(0, c0)
        grad.setColorAt(1, c1)
        painter.fillPath(fill, QBrush(grad))
        pen = QPen(color, 1.5)
        painter.setPen(pen)
        painter.drawPath(path)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        pad = 4
        painter.fillRect(0, 0, w, h, QColor('#0d1117'))
        self._draw_line(painter, self._down, QColor('#00e5a0'), w, h, pad)
        self._draw_line(painter, self._up,   QColor('#4d9fff'), w, h, pad)
        painter.end()


class ConnectOrb(QWidget):
    """The big circular connection state indicator."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(120, 120)
        self._state = 'disconnected'  # 'connected' | 'connecting' | 'disconnected'
        self._angle = 0
        self._spin_timer = QTimer(self)
        self._spin_timer.timeout.connect(self._tick)

    def set_state(self, state: str):
        self._state = state
        if state == 'connecting':
            self._spin_timer.start(30)
        else:
            self._spin_timer.stop()
        self.update()

    def _tick(self):
        self._angle = (self._angle + 6) % 360
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), self.height()
        cx, cy, r = w / 2, h / 2, min(w, h) / 2 - 8

        # Outer ring
        if self._state == 'connected':
            ring_color = QColor('#00e5a0')
        elif self._state == 'connecting':
            ring_color = QColor('#4d9fff')
        else:
            ring_color = QColor('#3a4455')

        pen = QPen(ring_color, 4)
        p.setPen(pen)
        if self._state == 'connecting':
            p.drawArc(int(cx - r), int(cy - r), int(r * 2), int(r * 2),
                      self._angle * 16, 270 * 16)
        else:
            p.drawEllipse(QPointF(cx, cy), r, r)

        # Inner fill
        inner = r - 10
        if self._state == 'connected':
            fill = QColor('#0d2a1e')
        elif self._state == 'connecting':
            fill = QColor('#0d1f35')
        else:
            fill = QColor('#141b25')
        p.setBrush(QBrush(fill))
        p.setPen(Qt.NoPen)
        p.drawEllipse(QPointF(cx, cy), inner, inner)

        # Icon / text
        if self._state == 'connected':
            p.setPen(QPen(QColor('#00e5a0'), 3))
            # Draw checkmark
            pts = [QPointF(cx - 14, cy), QPointF(cx - 4, cy + 11), QPointF(cx + 14, cy - 11)]
            poly = QPolygonF(pts)
            path = QPainterPath()
            path.moveTo(pts[0])
            path.lineTo(pts[1])
            path.lineTo(pts[2])
            p.drawPath(path)
        elif self._state == 'disconnected':
            p.setPen(QPen(QColor('#5a6a80'), 3))
            # Draw X / power icon
            p.drawLine(QPointF(cx - 10, cy - 10), QPointF(cx + 10, cy + 10))
            p.drawLine(QPointF(cx + 10, cy - 10), QPointF(cx - 10, cy + 10))
        p.end()


class SideNavBtn(QPushButton):
    """Icon + label vertical nav button for the sidebar."""
    def __init__(self, icon_char: str, label: str, parent=None):
        super().__init__(parent)
        self._icon_char = icon_char
        self._label = label
        self.setCheckable(True)
        self.setFixedWidth(72)
        self.setMinimumHeight(64)
        self.setCursor(Qt.PointingHandCursor)
        self._refresh_style(False)

    def _refresh_style(self, checked: bool):
        if checked:
            self.setStyleSheet('''
                QPushButton {
                    background: #1a2744;
                    border: none;
                    border-left: 3px solid #4d9fff;
                    border-radius: 0;
                    color: #ffffff;
                    font-size: 11px;
                    padding: 6px 2px 4px 2px;
                }
            ''')
        else:
            self.setStyleSheet('''
                QPushButton {
                    background: transparent;
                    border: none;
                    border-left: 3px solid transparent;
                    border-radius: 0;
                    color: #5a6a80;
                    font-size: 11px;
                    padding: 6px 2px 4px 2px;
                }
                QPushButton:hover { background: #141c2a; color: #a0b4cc; }
            ''')

    def checkStateSet(self):
        super().checkStateSet()
        self._refresh_style(self.isChecked())

    def paintEvent(self, event):
        super().paintEvent(event)
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        color = QColor('#4d9fff') if self.isChecked() else (QColor('#a0b4cc') if self.underMouse() else QColor('#5a6a80'))
        # Icon
        font = QFont('Monospace', 16)
        p.setFont(font)
        p.setPen(color)
        p.drawText(QRectF(0, 6, self.width(), 36), Qt.AlignHCenter | Qt.AlignVCenter, self._icon_char)
        # Label
        font2 = QFont()
        font2.setPixelSize(10)
        p.setFont(font2)
        p.setPen(color)
        p.drawText(QRectF(0, 42, self.width(), 20), Qt.AlignHCenter | Qt.AlignTop, self._label)
        p.end()


class InfoCard(QFrame):
    """Small metric card matching the netmod.jpeg style."""
    def __init__(self, title: str, value: str = '—', parent=None):
        super().__init__(parent)
        self.setStyleSheet('QFrame { background: #111822; border: 1px solid #1e2d42; border-radius: 10px; }')
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        v = QVBoxLayout(self)
        v.setContentsMargins(14, 10, 14, 10)
        v.setSpacing(3)
        t = QLabel(title.upper())
        t.setStyleSheet('color: #4a5a70; font-size: 10px; font-weight: 600; letter-spacing: 1px; border: none;')
        self._val = QLabel(value)
        self._val.setStyleSheet('color: #e8f0fb; font-size: 18px; font-weight: 700; border: none;')
        v.addWidget(t)
        v.addWidget(self._val)

    def set_value(self, v: str):
        self._val.setText(v)

    def set_color(self, color: str):
        self._val.setStyleSheet(f'color: {color}; font-size: 18px; font-weight: 700; border: none;')


class TestResultDialog(QDialog):
    def __init__(self, parent, results: dict):
        super().__init__(parent)
        self.setWindowTitle('NetMod Connection Test Results')
        self.resize(700, 540)
        self.setStyleSheet('''
            QDialog { background: #0d1117; color: #e8edf4; font-size: 13px; }
            QTableWidget { background: #111822; border: 1px solid #1e2d42; border-radius: 8px; gridline-color: #1a2435; }
            QHeaderView::section { background: #161f2e; color: #4d9fff; padding: 7px; font-weight: bold; border: 0; }
            QPushButton { background: #1a3a6e; border: 0; border-radius: 6px; padding: 8px 20px; font-weight: 600; color: white; }
            QPushButton:hover { background: #2550a0; }
        ''')
        layout = QVBoxLayout(self)
        layout.setSpacing(14)

        overall_ok = results.get('overall', False)
        banner = QFrame()
        banner.setStyleSheet(
            f"background: {'#0d2219' if overall_ok else '#2a1010'}; "
            f"border: 1px solid {'#1a5c38' if overall_ok else '#6b2222'}; "
            f"border-radius: 10px; padding: 14px;"
        )
        bl = QVBoxLayout(banner)
        title = QLabel(f"{'✔  CONNECTED SUCCESSFULLY' if overall_ok else '✘  CONNECTION FAILED'}")
        title.setStyleSheet(f"font-size: 17px; font-weight: 800; color: {'#00e5a0' if overall_ok else '#ff6b6b'};")
        bl.addWidget(title)
        sub = QLabel(results.get('summary', ''))
        sub.setWordWrap(True)
        sub.setStyleSheet('color: #8fa5be; font-size: 12px;')
        bl.addWidget(sub)
        layout.addWidget(banner)

        table = QTableWidget(8, 3)
        table.setHorizontalHeaderLabels(['Stage', 'Status', 'Details'])
        table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        table.verticalHeader().setVisible(False)
        table.setEditTriggers(QTableWidget.NoEditTriggers)
        table.setAlternatingRowColors(True)

        stages = [
            ('1. Profile Validation',       results.get('profile_validation', False), results.get('profile_details', '')),
            ('2. DNS Resolution',           results.get('dns_resolution', False),     results.get('dns_details', '')),
            ('3. TCP Connection',           results.get('tcp_connection', False),     results.get('tcp_details', '')),
            ('4. TLS Handshake',            results.get('tls_handshake', None),       results.get('tls_details', '')),
            ('5. TLS Certificate Trust',    results.get('tls_cert_trust', None),      results.get('cert_trust_details', '')),
            ('6. TLS Hostname Verification',results.get('tls_hostname', None),        results.get('hostname_details', '')),
            ('7. SSH Handshake & Auth',     results.get('ssh_auth', False),           results.get('ssh_details', '')),
            ('8. Forwarding Capability',    results.get('forwarding', None),          results.get('forwarding_details', '')),
        ]

        for row, (name, status, detail) in enumerate(stages):
            table.setItem(row, 0, QTableWidgetItem(name))
            if status is True:
                st_item = QTableWidgetItem('  PASS')
                st_item.setForeground(QColor('#00e5a0'))
            elif status is False:
                st_item = QTableWidgetItem('  FAIL')
                st_item.setForeground(QColor('#ff6b6b'))
            else:
                st_item = QTableWidgetItem('  SKIP')
                st_item.setForeground(QColor('#5a6a80'))
            st_item.setFont(QFont('Sans', 10, QFont.Bold))
            table.setItem(row, 1, st_item)
            table.setItem(row, 2, QTableWidgetItem(detail))

        layout.addWidget(table)
        note = QLabel('This test did NOT modify any system routes, DNS, firewall, or desktop proxy settings.')
        note.setStyleSheet('color: #3a4a5e; font-size: 11px;')
        layout.addWidget(note)
        btn_row = QHBoxLayout()
        btn_row.addStretch()
        close_btn = QPushButton('Close')
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)


# ─── Main Window ──────────────────────────────────────────────────────────────

class NetMod(QMainWindow):
    def __init__(self):
        super().__init__()
        self.cfg = load_config()
        self.signals = Signals()
        self.signals.log.connect(self.add_log)
        self.signals.status.connect(self.set_status)
        self.signals.connected.connect(self.connection_changed)
        self.signals.test_result.connect(self.show_test_dialog)
        self.signals.tun_exited.connect(self.handle_tun_exit)
        self.signals.route.connect(self.update_route_label)
        self.signals.request_disconnect.connect(self.disconnect_tunnel)
        self.signals.uptime_tick.connect(self._update_uptime_display)

        self.transport = None
        self.tunnel = None
        self.tun_process = None
        self.connecting = False
        self.tun_manual_stop = False
        self.tun_gnome_snapshot = None
        self.tun_restore_toggles = None
        self._disconnecting = False
        self._cleaning_up = False
        self._reconnecting = False
        self._reconnect_cancel = threading.Event()
        self._session_start: float | None = None
        self._uptime_timer = QTimer(self)
        self._uptime_timer.timeout.connect(self._tick_uptime)

        self.previous_rx = psutil.net_io_counters().bytes_recv
        self.previous_tx = psutil.net_io_counters().bytes_sent
        self.prev_time = time.monotonic()
        self._session_down = 0.0
        self._session_up = 0.0

        self.setWindowTitle(f'NetMod {APP_VERSION}')
        self.resize(1060, 700)
        self.setMinimumSize(900, 620)
        self.setStyleSheet('''
            QMainWindow, QWidget#main_bg { background: #0d1117; color: #c8d8e8; font-size: 13px; }
            QScrollArea { background: transparent; border: none; }
            QScrollArea > QWidget > QWidget { background: transparent; }
            QLineEdit, QTextEdit, QComboBox, QSpinBox {
                background: #111822; border: 1px solid #1e2d42; border-radius: 7px;
                padding: 8px 10px; color: #e0ecff; min-height: 20px;
            }
            QLineEdit:focus, QTextEdit:focus, QComboBox:focus, QSpinBox:focus {
                border: 1px solid #4d9fff; background: #0f1e30;
            }
            QComboBox::drop-down { border: none; }
            QComboBox QAbstractItemView { background: #111822; border: 1px solid #1e2d42; color: #e0ecff; }
            QPushButton {
                background: #1a3a6e; border: 0; border-radius: 8px;
                padding: 9px 16px; font-weight: 600; color: white;
            }
            QPushButton:hover { background: #2550a0; }
            QPushButton:disabled { background: #141c28; color: #3a4a5e; }
            QGroupBox {
                border: 1px solid #1e2d42; border-radius: 10px; margin-top: 14px;
                padding: 14px; font-weight: 600; color: #4d9fff;
            }
            QGroupBox::title { subcontrol-origin: margin; left: 14px; padding: 0 6px; }
            QCheckBox { color: #9ab0cc; spacing: 8px; }
            QCheckBox::indicator { width: 16px; height: 16px; border-radius: 4px; border: 1px solid #2a3d55; background: #111822; }
            QCheckBox::indicator:checked { background: #1a5a9e; border-color: #4d9fff; }
            QLabel { color: #9ab0cc; }
            QTextEdit { font-family: monospace; font-size: 12px; }
        ''')

        self.build_ui()
        self.load_profile_ui()

        self._speed_timer = QTimer(self)
        self._speed_timer.timeout.connect(self.refresh_speed)
        self._speed_timer.start(1000)

        # Tray
        icon_path = Path(__file__).parent.parent / 'assets' / 'netmod.svg'
        self.tray = QSystemTrayIcon(QIcon(str(icon_path)), self)
        self.tray_menu = QMenu()
        self.tray_menu.addAction('Open NetMod', self.show_from_tray)
        self.tray_menu.addSeparator()
        self.tray_menu.addAction('Quit NetMod', self.quit_app)
        self.tray.setContextMenu(self.tray_menu)
        self.tray.activated.connect(self.tray_activated)
        self.tray.show()

    # ── UI build ──────────────────────────────────────────────────────────────

    def build_ui(self):
        root = QWidget()
        root.setObjectName('main_bg')
        self.setCentralWidget(root)
        outer = QHBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # ── Sidebar ──
        sidebar = QWidget()
        sidebar.setFixedWidth(72)
        sidebar.setStyleSheet('background: #080d14; border-right: 1px solid #111822;')
        sb = QVBoxLayout(sidebar)
        sb.setContentsMargins(0, 16, 0, 16)
        sb.setSpacing(0)

        logo = QLabel('⬡')
        logo.setAlignment(Qt.AlignCenter)
        logo.setStyleSheet('color: #4d9fff; font-size: 26px; padding: 10px 0; background: transparent;')
        sb.addWidget(logo)
        sb.addSpacing(16)

        self._nav_btns: list[SideNavBtn] = []
        self._nav_pages = QStackedWidget()

        nav_defs = [
            ('⌂', 'Speed'),
            ('⊕', 'Servers'),
            ('≡', 'Logs'),
            ('⚙', 'Settings'),
        ]
        for icon, label in nav_defs:
            btn = SideNavBtn(icon, label)
            btn.clicked.connect(lambda checked, lbl=label: self._switch_page(lbl))
            self._nav_btns.append(btn)
            sb.addWidget(btn)

        sb.addStretch()
        outer.addWidget(sidebar)

        # ── Main area ──
        outer.addWidget(self._nav_pages, 1)

        self._build_speed_page()
        self._build_servers_page()
        self._build_logs_page()
        self._build_settings_page()

        # Activate first page
        self._nav_btns[0].setChecked(True)
        self._nav_pages.setCurrentIndex(0)

    def _switch_page(self, label: str):
        idx = {'Speed': 0, 'Servers': 1, 'Logs': 2, 'Settings': 3}.get(label, 0)
        for i, btn in enumerate(self._nav_btns):
            btn.setChecked(i == idx)
        self._nav_pages.setCurrentIndex(idx)

    # ── Speed / Dashboard page ─────────────────────────────────────────────

    def _build_speed_page(self):
        page = QWidget()
        page.setStyleSheet('background: #0d1117;')
        v = QVBoxLayout(page)
        v.setContentsMargins(28, 24, 28, 20)
        v.setSpacing(16)

        # Header
        hdr = QHBoxLayout()
        title_lbl = QLabel('Dashboard')
        title_lbl.setStyleSheet('color: #e0ecff; font-size: 20px; font-weight: 700;')
        hdr.addWidget(title_lbl)
        hdr.addStretch()
        self._profile_badge = QLabel('No profile')
        self._profile_badge.setStyleSheet(
            'color: #4d9fff; font-size: 12px; font-weight: 600; '
            'background: #0f1e30; border: 1px solid #1a3a6e; border-radius: 5px; padding: 4px 10px;'
        )
        hdr.addWidget(self._profile_badge)
        v.addLayout(hdr)

        # Top row: orb + status + connect/disconnect
        top_row = QHBoxLayout()
        top_row.setSpacing(24)

        orb_col = QVBoxLayout()
        orb_col.setAlignment(Qt.AlignCenter)
        self._orb = ConnectOrb()
        orb_col.addWidget(self._orb, 0, Qt.AlignCenter)
        self._status_lbl = QLabel('Disconnected')
        self._status_lbl.setAlignment(Qt.AlignCenter)
        self._status_lbl.setStyleSheet('color: #5a6a80; font-size: 15px; font-weight: 600;')
        orb_col.addWidget(self._status_lbl)
        orb_col.addSpacing(4)
        self._server_lbl = QLabel('')
        self._server_lbl.setAlignment(Qt.AlignCenter)
        self._server_lbl.setStyleSheet('color: #3a4a5e; font-size: 11px;')
        orb_col.addWidget(self._server_lbl)
        top_row.addLayout(orb_col)

        # Buttons + uptime + proxy
        right_col = QVBoxLayout()
        right_col.setSpacing(10)

        btn_row = QHBoxLayout()
        self.connect_btn = QPushButton('Connect')
        self.connect_btn.setFixedHeight(42)
        self.connect_btn.setStyleSheet('background: #0d4a2e; border: 1px solid #1a7a4a; border-radius: 8px; color: #00e5a0; font-size: 14px; font-weight: 700;')
        self.connect_btn.clicked.connect(self.connect_tunnel)

        self.reconnect_btn = QPushButton('↻  Reconnect')
        self.reconnect_btn.setFixedHeight(42)
        self.reconnect_btn.setEnabled(False)
        self.reconnect_btn.setStyleSheet('background: #0f2642; border: 1px solid #1c4b82; border-radius: 8px; color: #4d9fff; font-size: 14px; font-weight: 700;')
        self.reconnect_btn.clicked.connect(self.manual_reconnect)

        self.disconnect_btn = QPushButton('Disconnect')
        self.disconnect_btn.setFixedHeight(42)
        self.disconnect_btn.setEnabled(False)
        self.disconnect_btn.setStyleSheet('background: #3a1010; border: 1px solid #7a2020; border-radius: 8px; color: #ff6b6b; font-size: 14px; font-weight: 700;')
        self.disconnect_btn.clicked.connect(self.disconnect_tunnel)

        btn_row.addWidget(self.connect_btn)
        btn_row.addWidget(self.reconnect_btn)
        btn_row.addWidget(self.disconnect_btn)
        right_col.addLayout(btn_row)

        self._uptime_card = InfoCard('Uptime', '—')
        right_col.addWidget(self._uptime_card)

        self._proxy_card = InfoCard('System Proxy', 'OFF')
        right_col.addWidget(self._proxy_card)

        self._route_card = InfoCard('Network Route', 'Not connected')
        right_col.addWidget(self._route_card)

        top_row.addLayout(right_col, 1)
        v.addLayout(top_row)

        # Bandwidth chart
        bw_frame = QFrame()
        bw_frame.setStyleSheet('QFrame { background: #0d1117; border: 1px solid #1e2d42; border-radius: 10px; }')
        bw_v = QVBoxLayout(bw_frame)
        bw_v.setContentsMargins(14, 10, 14, 10)
        bw_v.setSpacing(6)
        bw_hdr = QHBoxLayout()
        bw_title = QLabel('BANDWIDTH')
        bw_title.setStyleSheet('color: #3a4a5e; font-size: 10px; font-weight: 700; letter-spacing: 1px; border: none;')
        bw_hdr.addWidget(bw_title)
        bw_hdr.addStretch()
        self._bw_down_lbl = QLabel('↓ 0 B/s')
        self._bw_down_lbl.setStyleSheet('color: #00e5a0; font-size: 12px; font-weight: 600; border: none;')
        self._bw_up_lbl = QLabel('↑ 0 B/s')
        self._bw_up_lbl.setStyleSheet('color: #4d9fff; font-size: 12px; font-weight: 600; border: none;')
        bw_hdr.addWidget(self._bw_down_lbl)
        bw_hdr.addSpacing(16)
        bw_hdr.addWidget(self._bw_up_lbl)
        bw_v.addLayout(bw_hdr)
        self._chart = BandwidthChart()
        bw_v.addWidget(self._chart)
        v.addWidget(bw_frame)

        # Session data row
        ses_row = QHBoxLayout()
        ses_row.setSpacing(14)
        self._down_card = InfoCard('Download', '0 B/s')
        self._down_card.set_color('#00e5a0')
        self._up_card = InfoCard('Upload', '0 B/s')
        self._up_card.set_color('#4d9fff')
        self._sess_down_card = InfoCard('Session Downloaded', '0 B')
        self._sess_up_card = InfoCard('Session Uploaded', '0 B')
        for c in [self._down_card, self._up_card, self._sess_down_card, self._sess_up_card]:
            ses_row.addWidget(c)
        v.addLayout(ses_row)

        # Security / Protocol row
        sec_row = QHBoxLayout()
        sec_row.setSpacing(14)
        self._proto_card = InfoCard('Protocol', 'SSH/TLS')
        self._dns_card = InfoCard('DNS', '1.1.1.1')
        self._ipv6_card = InfoCard('IPv6 Leak Guard', 'ON')
        self._ipv6_card.set_color('#00e5a0')
        for c in [self._proto_card, self._dns_card, self._ipv6_card]:
            sec_row.addWidget(c)
        v.addLayout(sec_row)

        self._nav_pages.addWidget(page)

    # ── Servers / Tunnel page ──────────────────────────────────────────────

    def _build_servers_page(self):
        page = QWidget()
        page.setStyleSheet('background: #0d1117;')
        h = QHBoxLayout(page)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(0)

        # Left: profile list panel
        left = QWidget()
        left.setFixedWidth(260)
        left.setStyleSheet('background: #080d14; border-right: 1px solid #111822;')
        lv = QVBoxLayout(left)
        lv.setContentsMargins(14, 20, 14, 14)
        lv.setSpacing(10)

        srv_hdr = QHBoxLayout()
        srv_title = QLabel('Servers')
        srv_title.setStyleSheet('color: #e0ecff; font-size: 15px; font-weight: 700;')
        srv_hdr.addWidget(srv_title)
        srv_hdr.addStretch()
        new_btn = QPushButton('+')
        new_btn.setFixedSize(28, 28)
        new_btn.setStyleSheet('QPushButton { background: #111822; border: 1px solid #1e2d42; border-radius: 6px; color: #4d9fff; font-size: 16px; font-weight: 700; padding: 0; } QPushButton:hover { background: #1a2f4e; }')
        new_btn.setToolTip('New profile')
        new_btn.clicked.connect(self.new_profile)
        srv_hdr.addWidget(new_btn)
        lv.addLayout(srv_hdr)

        self.profile_list = QListWidget()
        self.profile_list.setStyleSheet('''
            QListWidget { background: transparent; border: none; color: #c8d8e8; }
            QListWidget::item { padding: 10px 8px; border-radius: 7px; margin-bottom: 2px; }
            QListWidget::item:selected { background: #1a2744; color: #ffffff; }
            QListWidget::item:hover:!selected { background: #111822; }
        ''')
        self.profile_list.currentRowChanged.connect(self.select_profile)
        lv.addWidget(self.profile_list, 1)

        # Test + Delete row
        bot_row = QHBoxLayout()
        self.test_btn = QPushButton('Test')
        self.test_btn.setStyleSheet('QPushButton { background: #111c2e; border: 1px solid #1a3a6e; border-radius: 7px; color: #4d9fff; font-size: 12px; padding: 7px 10px; } QPushButton:hover { background: #1a2f4e; }')
        self.test_btn.clicked.connect(self.test_connection)
        del_btn = QPushButton('Delete')
        del_btn.setStyleSheet('QPushButton { background: #2a1010; border: 1px solid #5a2020; border-radius: 7px; color: #ff6b6b; font-size: 12px; padding: 7px 10px; } QPushButton:hover { background: #3a1515; }')
        del_btn.clicked.connect(self.delete_profile)
        bot_row.addWidget(self.test_btn)
        bot_row.addWidget(del_btn)
        lv.addLayout(bot_row)

        h.addWidget(left)

        # Right: profile editor
        right_scroll = QScrollArea()
        right_scroll.setWidgetResizable(True)
        right_scroll.setStyleSheet('QScrollArea { background: #0d1117; border: none; }')
        right_w = QWidget()
        right_w.setStyleSheet('background: #0d1117;')
        right_scroll.setWidget(right_w)
        rv = QVBoxLayout(right_w)
        rv.setContentsMargins(24, 20, 24, 20)
        rv.setSpacing(16)

        # Profile name + save
        ph = QHBoxLayout()
        self.profile_name = QLineEdit()
        self.profile_name.setPlaceholderText('Profile name…')
        self.profile_name.setStyleSheet('font-size: 15px; font-weight: 600; color: #e0ecff;')
        ph.addWidget(self.profile_name, 1)
        save_btn = QPushButton('Save Profile')
        save_btn.clicked.connect(self.save_profile)
        ph.addWidget(save_btn)
        rv.addLayout(ph)

        # SSH creds
        ssh_group = QGroupBox('SSH Connection')
        sf = QFormLayout(ssh_group)
        sf.setSpacing(10)
        self.ssh_host = QLineEdit()
        self.ssh_host.setPlaceholderText('uk3.taskflowhub.org')
        self.ssh_port = QSpinBox()
        self.ssh_port.setRange(1, 65535)
        self.ssh_port.setValue(443)
        self.ssh_user = QLineEdit()
        self.ssh_user.setPlaceholderText('username')
        self.ssh_host_key_fingerprint = QLineEdit()
        self.ssh_host_key_fingerprint.setPlaceholderText('SHA256:… (optional, strongly recommended)')
        pw_box = QHBoxLayout()
        self.ssh_pass = QLineEdit()
        self.ssh_pass.setPlaceholderText('SSH password')
        self.ssh_pass.setEchoMode(QLineEdit.Password)
        self.pw_toggle = QPushButton('👁')
        self.pw_toggle.setFixedSize(36, 36)
        self.pw_toggle.setStyleSheet('background: #111822; border: 1px solid #1e2d42; border-radius: 6px; font-size: 14px;')
        self.pw_toggle.clicked.connect(self.toggle_password_visibility)
        pw_box.addWidget(self.ssh_pass, 1)
        pw_box.addWidget(self.pw_toggle)
        sf.addRow('SSH Host', self.ssh_host)
        sf.addRow('SSH Port', self.ssh_port)
        sf.addRow('Username', self.ssh_user)
        sf.addRow('Host Key Pin', self.ssh_host_key_fingerprint)
        sf.addRow('Password', pw_box)
        rv.addWidget(ssh_group)

        # TLS group
        tls_group = QGroupBox('TLS / SSL Configuration')
        tfl = QFormLayout(tls_group)
        tfl.setSpacing(10)
        self.tls_to_ssh = QCheckBox('TLS-wrap SSH connection (port 443, hides SSH fingerprint)')
        self.tls_to_ssh.setChecked(True)
        self.sni = QLineEdit()
        self.sni.setPlaceholderText('Optional SNI override — blank = SSH host')
        self.verify_tls = QCheckBox('Verify TLS certificate chain')
        self.verify_tls.setChecked(True)
        self.cert_verify_mode = QComboBox()
        self.cert_verify_mode.addItems([
            'Destination SSH Host (Recommended)',
            'SNI Hostname',
            'Custom Hostname',
        ])
        self.cert_verify_host = QLineEdit()
        self.cert_verify_host.setPlaceholderText('Custom cert hostname')
        self.cert_verify_host.setEnabled(False)
        self.cert_verify_mode.currentIndexChanged.connect(self.on_cert_mode_changed)
        self.allow_insecure_tls = QCheckBox('Diagnostic mode: allow unverified TLS (insecure)')
        tfl.addRow(self.tls_to_ssh)
        tfl.addRow('SNI', self.sni)
        tfl.addRow(self.verify_tls)
        tfl.addRow('Cert verify against', self.cert_verify_mode)
        tfl.addRow('Custom cert host', self.cert_verify_host)
        tfl.addRow(self.allow_insecure_tls)
        rv.addWidget(tls_group)

        # Routing
        tun_group = QGroupBox('Routing & Network')
        tgl = QFormLayout(tun_group)
        tgl.setSpacing(10)
        self.connection_mode = QComboBox()
        self.connection_mode.addItems([
            'System-wide TUN (SSH SOCKS + tun2socks)',
            'Local HTTP/SOCKS proxy (no TUN / legacy)',
        ])
        self.tun_dns = QLineEdit('1.1.1.1')
        self.tun_block_ipv6 = QCheckBox('Block IPv6 outside tunnel (prevents leaks)')
        self.tun_block_ipv6.setChecked(True)
        tgl.addRow('Mode', self.connection_mode)
        tgl.addRow('Tunnel DNS', self.tun_dns)
        tgl.addRow(self.tun_block_ipv6)
        rv.addWidget(tun_group)
        rv.addStretch()

        h.addWidget(right_scroll, 1)
        self._nav_pages.addWidget(page)

    # ── Logs page ─────────────────────────────────────────────────────────

    def _build_logs_page(self):
        page = QWidget()
        page.setStyleSheet('background: #0d1117;')
        v = QVBoxLayout(page)
        v.setContentsMargins(24, 20, 24, 16)
        v.setSpacing(10)
        hdr = QHBoxLayout()
        t = QLabel('Logs')
        t.setStyleSheet('color: #e0ecff; font-size: 20px; font-weight: 700;')
        hdr.addWidget(t)
        hdr.addStretch()
        clr = QPushButton('Clear')
        clr.setStyleSheet('QPushButton { background: #111822; border: 1px solid #1e2d42; border-radius: 7px; color: #5a6a80; padding: 6px 14px; } QPushButton:hover { color: #ff6b6b; border-color: #5a2020; }')
        hdr.addWidget(clr)
        v.addLayout(hdr)
        self.log_view = QTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setStyleSheet('background: #080d14; border: 1px solid #111822; border-radius: 10px; color: #7a9ab8; font-family: monospace; font-size: 12px;')
        clr.clicked.connect(self.log_view.clear)
        v.addWidget(self.log_view)
        self._nav_pages.addWidget(page)

    # ── Settings page ─────────────────────────────────────────────────────

    def _build_settings_page(self):
        page = QWidget()
        page.setStyleSheet('background: #0d1117;')
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet('QScrollArea { background: #0d1117; border: none; }')
        inner = QWidget()
        inner.setStyleSheet('background: #0d1117;')
        scroll.setWidget(inner)
        pv = QVBoxLayout(page)
        pv.setContentsMargins(0, 0, 0, 0)
        pv.addWidget(scroll)

        v = QVBoxLayout(inner)
        v.setContentsMargins(28, 20, 28, 20)
        v.setSpacing(16)

        t = QLabel('Settings')
        t.setStyleSheet('color: #e0ecff; font-size: 20px; font-weight: 700;')
        v.addWidget(t)

        # Standalone proxy
        box = QGroupBox('Desktop Proxy Endpoint')
        pf = QFormLayout(box)
        pf.setSpacing(10)
        self.proxy_source = QComboBox()
        self.proxy_source.addItems(['Standalone proxy', 'SSH tunnel (local 127.0.0.1)'])
        self.system_host = QLineEdit(self.cfg.get('upstream_host', ''))
        self.system_host.setPlaceholderText('127.0.0.1 or proxy.example.com')
        self.system_port = QSpinBox()
        self.system_port.setRange(1, 65535)
        self.system_port.setValue(int(self.cfg.get('upstream_port', 8080)))
        self.system_mode = QComboBox()
        self.system_mode.addItems(['HTTP', 'HTTPS', 'SOCKS5', 'Both (HTTP + SOCKS5)'])
        pf.addRow('Source', self.proxy_source)
        pf.addRow('Host', self.system_host)
        pf.addRow('Port', self.system_port)
        pf.addRow('Protocol', self.system_mode)
        v.addWidget(box)

        proxy_toggles = QGroupBox('Active Proxy Routing')
        ptv = QVBoxLayout(proxy_toggles)
        self.proxy_toggle = QCheckBox('Enable GNOME desktop system proxy')
        self.proxy_toggle.setChecked(bool(self.cfg.get('system_proxy_enabled')))
        self.proxy_toggle.toggled.connect(self.toggle_system_proxy)
        self.apt_toggle = QCheckBox('Configure APT package manager proxy (/etc/apt/apt.conf.d/)')
        self.apt_toggle.setChecked(bool(self.cfg.get('apt_proxy_enabled')))
        self.apt_toggle.toggled.connect(self.toggle_apt_proxy)
        self.pip_toggle = QCheckBox('Configure system-wide pip proxy (/etc/pip.conf)')
        self.pip_toggle.setChecked(bool(self.cfg.get('pip_proxy_enabled')))
        self.pip_toggle.toggled.connect(self.toggle_pip_proxy)
        ptv.addWidget(self.proxy_toggle)
        ptv.addWidget(self.apt_toggle)
        ptv.addWidget(self.pip_toggle)
        note_label = QLabel(
            'When System-wide TUN is active, all IPv4 traffic routes at the kernel level — '
            'desktop proxy settings are automatically bypassed.'
        )
        note_label.setWordWrap(True)
        note_label.setStyleSheet('color: #3a4a5e; font-size: 11px;')
        ptv.addWidget(note_label)
        v.addWidget(proxy_toggles)
        v.addStretch()

        self._nav_pages.addWidget(page)

    # ── Metric helpers ─────────────────────────────────────────────────────

    def make_metric(self, title, val):
        """Legacy compat shim — returns an InfoCard."""
        card = InfoCard(title, val)
        return card

    def on_cert_mode_changed(self, idx):
        self.cert_verify_host.setEnabled(idx == 2)

    def toggle_password_visibility(self):
        if self.ssh_pass.echoMode() == QLineEdit.Password:
            self.ssh_pass.setEchoMode(QLineEdit.Normal)
            self.pw_toggle.setText('🙈')
        else:
            self.ssh_pass.setEchoMode(QLineEdit.Password)
            self.pw_toggle.setText('👁')

    # ── Profile management ─────────────────────────────────────────────────

    def load_profile_ui(self):
        profiles = self.cfg.get('server_profiles', [])
        self.profile_list.blockSignals(True)
        self.profile_list.clear()
        self.profile_list.addItems([p.get('name', 'Unnamed') for p in profiles])
        self.profile_list.blockSignals(False)
        if profiles:
            idx = min(self.cfg.get('selected_profile', 0), len(profiles) - 1)
            self.profile_list.setCurrentRow(idx)
            self.select_profile(idx)

    def current_profile(self):
        return {
            'name': self.profile_name.text().strip(),
            'ssh_host': self.ssh_host.text().strip(),
            'ssh_port': self.ssh_port.value(),
            'ssh_user': self.ssh_user.text().strip(),
            'ssh_host_key_fingerprint': self.ssh_host_key_fingerprint.text().strip(),
            'ssh_pass': self.ssh_pass.text(),
            'tls_to_ssh': self.tls_to_ssh.isChecked(),
            'sni': self.sni.text().strip(),
            'verify_tls': self.verify_tls.isChecked(),
            'cert_verify_mode': self.cert_verify_mode.currentText(),
            'cert_verify_host': self.cert_verify_host.text().strip(),
            'allow_insecure_tls': self.allow_insecure_tls.isChecked(),
            'connection_mode': self.connection_mode.currentText(),
            'tun_dns': self.tun_dns.text().strip(),
            'tun_block_ipv6': self.tun_block_ipv6.isChecked(),
            'proxy_host': '',
            'proxy_port': 8080,
            'payload': '',
        }

    def select_profile(self, index):
        profiles = self.cfg.get('server_profiles', [])
        if not (0 <= index < len(profiles)):
            return
        p = profiles[index]
        self.profile_name.setText(p.get('name', ''))
        self.ssh_host.setText(p.get('ssh_host', ''))
        self.ssh_port.setValue(int(p.get('ssh_port', 443)))
        self.ssh_user.setText(p.get('ssh_user', ''))
        self.ssh_host_key_fingerprint.setText(p.get('ssh_host_key_fingerprint', ''))
        self.tls_to_ssh.setChecked(bool(p.get('tls_to_ssh', True)))
        self.sni.setText(p.get('sni', ''))
        self.verify_tls.setChecked(bool(p.get('verify_tls', True)))
        mode_str = p.get('cert_verify_mode', 'Destination SSH Host')
        idx = self.cert_verify_mode.findText(mode_str)
        if idx >= 0:
            self.cert_verify_mode.setCurrentIndex(idx)
        self.cert_verify_host.setText(p.get('cert_verify_host', ''))
        self.allow_insecure_tls.setChecked(bool(p.get('allow_insecure_tls', False)))
        conn_mode = p.get('connection_mode', 'System-wide TUN (SSH SOCKS + tun2socks)')
        cidx = self.connection_mode.findText(conn_mode)
        if cidx >= 0:
            self.connection_mode.setCurrentIndex(cidx)
        self.tun_dns.setText(p.get('tun_dns', '1.1.1.1'))
        self.tun_block_ipv6.setChecked(bool(p.get('tun_block_ipv6', True)))
        pw = ''
        if keyring:
            try:
                pw = keyring.get_password('NetMod', p.get('name', '')) or ''
            except Exception:
                pass
        self.ssh_pass.setText(pw)
        self.cfg['selected_profile'] = index
        self._profile_badge.setText(f"{p.get('name', 'Server')}  ·  {p.get('ssh_host', '')}:{p.get('ssh_port', 443)}")
        self._server_lbl.setText(f"{p.get('ssh_host', '')}:{p.get('ssh_port', 443)}")
        # Update security cards
        self._dns_card.set_value(p.get('tun_dns', '1.1.1.1'))
        ipv6_on = bool(p.get('tun_block_ipv6', True))
        self._ipv6_card.set_value('ON' if ipv6_on else 'OFF')
        self._ipv6_card.set_color('#00e5a0' if ipv6_on else '#5a6a80')
        tls = bool(p.get('tls_to_ssh', False))
        self._proto_card.set_value('SSH + TLS' if tls else 'SSH')

    def new_profile(self):
        self.profile_list.clearSelection()
        self.profile_name.clear()
        self.ssh_host.clear()
        self.ssh_port.setValue(443)
        self.ssh_user.clear()
        self.ssh_host_key_fingerprint.clear()
        self.ssh_pass.clear()
        self.sni.clear()
        self.tls_to_ssh.setChecked(True)
        self.verify_tls.setChecked(True)
        self.cert_verify_mode.setCurrentIndex(0)
        self.cert_verify_host.clear()
        self.allow_insecure_tls.setChecked(False)
        self.connection_mode.setCurrentIndex(0)
        self.tun_dns.setText('1.1.1.1')
        self.tun_block_ipv6.setChecked(True)
        self._switch_page('Servers')

    def save_profile(self):
        p = self.current_profile()
        if not p['name'] or not p['ssh_host'] or not p['ssh_user']:
            QMessageBox.warning(self, 'Missing details', 'Profile name, SSH host and username are required.')
            return
        profiles = self.cfg.setdefault('server_profiles', [])
        idx = self.profile_list.currentRow()
        pw = p.pop('ssh_pass', '')
        if keyring and pw:
            try:
                keyring.set_password('NetMod', p['name'], pw)
            except Exception as e:
                self.add_log(f"Keyring warning: {e}")
        if 0 <= idx < len(profiles):
            profiles[idx] = p
        else:
            profiles.append(p)
            idx = len(profiles) - 1
        self.cfg['selected_profile'] = idx
        save_config(self.cfg)
        self.load_profile_ui()
        self.profile_list.setCurrentRow(idx)
        self.ssh_pass.setText(pw)
        self.add_log(f"Saved profile: {p['name']}")
        QMessageBox.information(self, 'Saved', f"Profile '{p['name']}' saved.")

    def delete_profile(self):
        idx = self.profile_list.currentRow()
        profiles = self.cfg.get('server_profiles', [])
        if not (0 <= idx < len(profiles)):
            return
        name = profiles[idx].get('name', '')
        del profiles[idx]
        if keyring:
            try:
                keyring.delete_password('NetMod', name)
            except Exception:
                pass
        self.cfg['selected_profile'] = 0
        save_config(self.cfg)
        self.load_profile_ui()
        self.add_log(f"Deleted profile: {name}")

    # ── Test connection ────────────────────────────────────────────────────

    def test_connection(self):
        p = self.current_profile()
        if not p.get('ssh_host') or not p.get('ssh_user') or not p.get('ssh_pass'):
            QMessageBox.warning(self, 'Profile Incomplete', 'Enter SSH host, username, and password before testing.')
            return
        self.test_btn.setEnabled(False)
        self.test_btn.setText('Testing…')
        self.add_log("Starting non-destructive connection test...")
        threading.Thread(target=self._test_worker, args=(p,), daemon=True).start()

    def _test_worker(self, p: dict):
        results = {
            'overall': False, 'summary': '',
            'profile_validation': True, 'profile_details': f"{p['ssh_user']}@{p['ssh_host']}:{p['ssh_port']}",
            'dns_resolution': False, 'dns_details': '',
            'tcp_connection': False, 'tcp_details': '',
            'tls_handshake': None, 'tls_details': 'Not requested',
            'tls_cert_trust': None, 'cert_trust_details': 'Not requested',
            'tls_hostname': None, 'hostname_details': 'Not requested',
            'ssh_auth': False, 'ssh_details': '',
            'forwarding': None, 'forwarding_details': 'Not reached',
        }
        tr = None
        raw_sock = None
        try:
            t0 = time.time()
            ip = resolve_endpoint_ip(p['ssh_host'], p)
            dns_ms = int((time.time() - t0) * 1000)
            results['dns_resolution'] = True
            results['dns_details'] = f"Resolved to {ip} in {dns_ms}ms"
            self.signals.log.emit(f"DNS: PASS ({ip})")

            t0 = time.time()
            raw_sock = socket.create_connection((ip, int(p['ssh_port'])), timeout=10)
            _tune_socket(raw_sock)
            tcp_ms = int((time.time() - t0) * 1000)
            results['tcp_connection'] = True
            results['tcp_details'] = f"TCP port {p['ssh_port']} open ({tcp_ms}ms)"
            self.signals.log.emit(f"TCP: PASS ({tcp_ms}ms)")

            stream = raw_sock
            if p.get('tls_to_ssh'):
                sni = p.get('sni', '').strip() or p['ssh_host']
                cert_mode = p.get('cert_verify_mode', 'Destination SSH Host')
                cert_target = sni if 'SNI' in cert_mode else (p.get('cert_verify_host', '').strip() or p['ssh_host'] if 'Custom' in cert_mode else p['ssh_host'])
                wrapped, tls_info = wrap_tls_stream(raw_sock, sni_hostname=sni, verify_tls=p.get('verify_tls', True), cert_verify_host=cert_target, allow_insecure=p.get('allow_insecure_tls', False))
                stream = wrapped
                results['tls_handshake'] = True
                results['tls_details'] = f"{tls_info.get('version')}, {tls_info.get('cipher')} (SNI: '{sni}')"
                if p.get('allow_insecure_tls'):
                    results['tls_cert_trust'] = True
                    results['cert_trust_details'] = "Diagnostic (unverified CA)"
                    results['tls_hostname'] = True
                    results['hostname_details'] = "Diagnostic (hostname check skipped)"
                else:
                    results['tls_cert_trust'] = True
                    results['cert_trust_details'] = "Signed by trusted CA"
                    results['tls_hostname'] = True
                    results['hostname_details'] = f"Matches '{cert_target}'"
                self.signals.log.emit("TLS: PASS")

            tr = paramiko.Transport(stream)
            tr.start_client(timeout=12)
            remote_key = tr.get_remote_server_key()
            key_name = remote_key.get_name()
            fp = verify_ssh_host_key(p, remote_key, lambda m: self.signals.log.emit(m))
            tr.auth_password(p['ssh_user'], p['ssh_pass'])
            if not tr.is_authenticated():
                raise RuntimeError("SSH credentials rejected.")
            results['ssh_auth'] = True
            results['ssh_details'] = f"Authenticated. Key: {key_name}; {fp}"
            self.signals.log.emit("SSH Auth: PASS")

            try:
                ch = tr.open_channel('direct-tcpip', ('1.1.1.1', 80), ('127.0.0.1', 0), timeout=6)
                if ch:
                    ch.close()
                    results['forwarding'] = True
                    results['forwarding_details'] = "direct-tcpip ACCEPTED"
                else:
                    results['forwarding'] = False
                    results['forwarding_details'] = "Server rejected direct-tcpip"
            except Exception as fe:
                results['forwarding'] = False
                results['forwarding_details'] = f"Forwarding unsupported: {fe}"

            results['overall'] = results['ssh_auth'] and (results['forwarding'] is not False)
            results['summary'] = "SSH auth and forwarding succeeded."
            self.signals.log.emit("Test complete.")
        except Exception as exc:
            results['overall'] = False
            results['summary'] = f"Test failed: {exc}"
            self.signals.log.emit(f"Test error: {exc}")
        finally:
            if tr:
                try:
                    tr.close()
                except Exception:
                    pass
            elif raw_sock:
                try:
                    raw_sock.close()
                except Exception:
                    pass
            self.signals.test_result.emit(results)

    def show_test_dialog(self, results: dict):
        self.test_btn.setEnabled(True)
        self.test_btn.setText('Test')
        dlg = TestResultDialog(self, results)
        dlg.exec()

    # ── Connection logic ───────────────────────────────────────────────────

    def connect_tunnel(self):
        if self.connecting or self.transport or self.tun_process or self._reconnecting:
            return
        self._reconnect_cancel.clear()
        p = self.current_profile()
        if not p['ssh_host'] or not p['ssh_user'] or not p['ssh_pass']:
            QMessageBox.warning(self, 'Profile Incomplete', 'Enter SSH host, username, and password first.')
            return
        self.connecting = True
        self.connect_btn.setEnabled(False)
        self.set_status('Connecting…')
        self._orb.set_state('connecting')
        mode = p.get('connection_mode', 'System-wide TUN (SSH SOCKS + tun2socks)')
        threading.Thread(target=self._connect_worker, args=(p, mode), daemon=True).start()

    def _connect_worker(self, p: dict, mode: str):
        try:
            max_attempts = 3
            tr = None
            for attempt in range(1, max_attempts + 1):
                server = None
                try:
                    self.signals.log.emit(f"Opening SSH transport (attempt {attempt}/{max_attempts})...")
                    tr = self._establish_session(p)
                    self.signals.log.emit("SSH authenticated.")
                    local_port = int(self.cfg.get('local_port', 10808))

                    server = TunnelServer(tr, '127.0.0.1', local_port, block_ipv6=bool(p.get('tun_block_ipv6', True)))
                    server.start()
                    self.transport = tr
                    self.tunnel = server
                    self.signals.route.emit(f"127.0.0.1:{local_port}")

                    if not mode.startswith('Local HTTP/SOCKS'):
                        self.signals.log.emit("Starting system-wide TUN via tun2socks...")
                        uid = os.getuid()
                        runtime = Path(f'/run/user/{uid}')
                        runtime.mkdir(parents=True, exist_ok=True)
                        cfg_data = {
                            'mode': 'socks_tun',
                            'tun_if': 'netmod0',
                            'socks_host': '127.0.0.1',
                            'socks_port': local_port,
                            'remote_host': p['ssh_host'],
                            'dns': p.get('tun_dns', '1.1.1.1'),
                            'block_ipv6': bool(p.get('tun_block_ipv6', True)),
                            'owner_pid': os.getpid(),
                            'owner_start': self._proc_start_time(os.getpid()),
                        }
                        fd, cfg_path = tempfile.mkstemp(prefix='netmod-cfg-', suffix='.json', dir=str(runtime))
                        os.fchmod(fd, 0o600)
                        with os.fdopen(fd, 'w') as f:
                            json.dump(cfg_data, f)
                        cmd = ['sudo', '-n', str(HELPER_BIN), 'start', cfg_path]
                        res = subprocess.run(['sudo', '-n', 'true'], capture_output=True)
                        if res.returncode != 0:
                            cmd = ['pkexec', str(HELPER_BIN), 'start', cfg_path]
                        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
                        self.tun_process = proc
                        threading.Thread(target=self._monitor_helper, args=(proc,), daemon=True).start()
                        self.signals.route.emit("netmod0 (System-wide)")
                        self.signals.log.emit("System-wide TUN active on netmod0.")
                    else:
                        self.signals.log.emit(f"Local proxy on 127.0.0.1:{local_port}.")

                    self.signals.connected.emit(True)
                    threading.Thread(target=self._watch_transport, args=(tr, p, mode), daemon=True).start()
                    break

                except Exception as exc:
                    if server:
                        try:
                            server.stop()
                        except Exception:
                            pass
                        if self.tunnel is server:
                            self.tunnel = None
                    if tr:
                        if self.transport is tr:
                            self.transport = None
                        try:
                            tr.close()
                        except Exception:
                            pass
                        tr = None
                    if self.tun_manual_stop:
                        return
                    if attempt < max_attempts:
                        self.signals.log.emit(f"Attempt {attempt} failed: {exc}. Retrying in 3s...")
                        time.sleep(3)
                        continue
                    self.signals.log.emit(f"Connection failed after {max_attempts} attempts: {exc}")
                    self.signals.log.emit("Tip: SSH providers limit to 1 concurrent session. Disconnect other devices first.")
                    self.signals.status.emit("Connection failed")
                    self.signals.connected.emit(False)
                    self.signals.request_disconnect.emit()
                    return
        finally:
            self.connecting = False

    def _establish_session(self, profile: dict) -> paramiko.Transport:
        """Open, verify and authenticate one SSH session and attach its liveness monitor."""
        log = lambda m: self.signals.log.emit(m)  # noqa: E731
        tr = open_transport(profile, log)
        try:
            tr.start_client(timeout=25)
            verify_ssh_host_key(profile, tr.get_remote_server_key(), log)
            log(f"Authenticating '{profile['ssh_user']}'...")
            tr.auth_password(profile['ssh_user'], profile['ssh_pass'])
            if not tr.is_authenticated():
                raise RuntimeError("SSH password authentication failed.")
        except Exception:
            try:
                tr.close()
            except Exception:
                pass
            raise
        tr._netmod_monitor = LivenessMonitor(tr, interval=10.0, dead_after=45.0, log=log,
                                             bridge=getattr(tr, '_netmod_bridge', None))
        return tr

    def _watch_transport(self, tr: paramiko.Transport, profile: dict, mode: str):
        """Watch the SSH session; log the cause of any drop and reconnect without touching TUN routes."""
        started = time.monotonic()
        last_stats = started
        while tr.is_active() and not self._reconnect_cancel.is_set():
            time.sleep(1)
            if self.tunnel and time.monotonic() - last_stats >= 60:
                last_stats = time.monotonic()
                self.signals.log.emit(f"Session stats: {self.tunnel.stats_line()}")
        if self._reconnect_cancel.is_set() or self.tun_manual_stop or self.transport is not tr:
            return
        mon = getattr(tr, '_netmod_monitor', None)
        if mon:
            mon.stop()
        lived = time.monotonic() - started
        self.signals.log.emit(f"SSH session ended after {lived:.0f}s. Cause: {describe_transport_death(tr)}")
        if self.tunnel:
            self.signals.log.emit(f"Stats at drop: {self.tunnel.stats_line()}")
        self.signals.log.emit("Holding TUN routes; reconnecting (new connections will wait for the tunnel)...")
        self.signals.status.emit("Reconnecting…")
        self._reconnect_transport(profile, mode, tr)

    RECONNECT_DELAYS = (0.5, 1, 2, 4, 8, 15)   # seconds before attempt 1, 2, ...; last value repeats
    RECONNECT_GIVE_UP_SECONDS = 600

    def _reconnect_transport(self, profile: dict, mode: str, old_transport: paramiko.Transport):
        """
        Replace the SSH session underneath the existing TUN routes and SOCKS listener.

        The SOCKS listener is NOT torn down: it keeps accepting connections and parks them
        until the new session is ready. Retries continue for RECONNECT_GIVE_UP_SECONDS with a
        quick first retry, then the normal cleanup runs.
        """
        if self._reconnecting:
            return
        self._reconnecting = True
        self.tun_manual_stop = False
        try:
            tunnel = self.tunnel
            self.transport = None
            if tunnel:
                tunnel.clear_transport()
            if old_transport:
                mon = getattr(old_transport, '_netmod_monitor', None)
                if mon:
                    mon.stop()
                try:
                    old_transport.close()
                except Exception:
                    pass

            local_port = int(self.cfg.get('local_port', 10808))
            deadline = time.monotonic() + self.RECONNECT_GIVE_UP_SECONDS
            attempt = 0
            while time.monotonic() < deadline:
                attempt += 1
                if self._reconnect_cancel.is_set() or self.tun_manual_stop:
                    self.signals.log.emit("Reconnect cancelled by user.")
                    return
                delay = self.RECONNECT_DELAYS[min(attempt - 1, len(self.RECONNECT_DELAYS) - 1)]
                self.signals.status.emit(f"Reconnecting (attempt {attempt})…")
                if self._reconnect_cancel.wait(delay):
                    return

                candidate = None
                try:
                    candidate = self._establish_session(profile)
                    if self._reconnect_cancel.is_set() or self.tun_manual_stop:
                        candidate.close()
                        return
                    if tunnel is None:
                        tunnel = TunnelServer(None, '127.0.0.1', local_port,
                                              block_ipv6=bool(profile.get('tun_block_ipv6', True)))
                        tunnel.start()
                        self.tunnel = tunnel
                    self.transport = candidate
                    tunnel.set_transport(candidate)
                    self.signals.log.emit(f"SSH tunnel restored on attempt {attempt}; routing and SOCKS port unchanged.")
                    self.signals.status.emit("Connected: System Tunnel Active")
                    self.signals.connected.emit(True)
                    threading.Thread(target=self._watch_transport,
                                     args=(candidate, profile, mode), daemon=True).start()
                    return
                except Exception as exc:
                    self.signals.log.emit(f"Reconnect attempt {attempt} failed: {exc}")
                    if candidate:
                        try:
                            candidate.close()
                        except Exception:
                            pass

            if not self._reconnect_cancel.is_set():
                self.signals.log.emit(
                    f"Could not reconnect within {self.RECONNECT_GIVE_UP_SECONDS // 60} minutes. Restoring network config.")
                self.signals.status.emit("Reconnection failed")
                self.signals.connected.emit(False)
                self.signals.request_disconnect.emit()
        finally:
            self._reconnecting = False

    def _monitor_helper(self, proc: subprocess.Popen):
        for line in proc.stdout:
            ln = line.strip()
            if not ln:
                continue
            if any(k in ln for k in ('[UDP]', '[TCP]', 'tunnel/udp.go', 'tunnel/tcp.go', 'caller":"tunnel/')):
                continue
            self.signals.log.emit(f"Helper: {ln}")
        code = proc.wait()
        self.signals.tun_exited.emit(f"Helper exited ({code})")

    def handle_tun_exit(self, reason):
        if not self.tun_manual_stop and self.tun_process is not None and not self._disconnecting:
            self.tun_process = None
            self.add_log(f"Tunnel helper terminated unexpectedly: {reason}")
            self.disconnect_tunnel()

    def manual_reconnect(self):
        """Immediately trigger reconnection without needing to manually disconnect first."""
        self.signals.log.emit("Manual reconnect requested by user.")
        self.set_status('Reconnecting…')
        self._orb.set_state('connecting')
        if hasattr(self, 'reconnect_btn') and isValid(self.reconnect_btn):
            self.reconnect_btn.setEnabled(False)

        def do_reconnect():
            self._reconnect_cancel.set()
            time.sleep(0.3)
            self._reconnect_cancel.clear()
            self.tun_manual_stop = False

            p = self.current_profile()
            mode = p.get('connection_mode', 'System-wide TUN (SSH SOCKS + tun2socks)')

            # If system TUN is already active, keep TUN routes intact and reconnect SSH transport!
            if self.tun_process and self.tun_process.poll() is None:
                self.signals.log.emit("Recovering SSH transport over existing system TUN routes...")
                old_tr = self.transport
                self._reconnect_transport(p, mode, old_tr)
            else:
                self._connect_worker(p, mode)

        threading.Thread(target=do_reconnect, daemon=True).start()

    def disconnect_tunnel(self):
        if QThread.currentThread() != self.thread():
            self.signals.request_disconnect.emit()
            return
        if getattr(self, '_disconnecting', False):
            return
        self._disconnecting = True
        try:
            self.connecting = False
            self._reconnect_cancel.set()
            self.tun_manual_stop = True
            self.set_status('Disconnecting…')
            self._orb.set_state('disconnected')
            self._uptime_timer.stop()
            self._session_start = None

            TunHelperClient.stop_tunnel()
            if self.tun_process:
                try:
                    self.tun_process.terminate()
                    self.tun_process.wait(timeout=2)
                except Exception:
                    try:
                        self.tun_process.kill()
                    except Exception:
                        pass
                self.tun_process = None

            if self.tunnel:
                try:
                    self.tunnel.stop()
                except Exception:
                    pass
                self.tunnel = None

            if self.transport:
                try:
                    self.transport.close()
                except Exception:
                    pass
                self.transport = None

            if hasattr(self, 'proxy_toggle') and isValid(self.proxy_toggle):
                if self.proxy_toggle.isChecked():
                    self.proxy_toggle.setChecked(False)
                else:
                    GnomeProxy.disable()
            if hasattr(self, 'apt_toggle') and isValid(self.apt_toggle):
                if self.apt_toggle.isChecked():
                    self.apt_toggle.setChecked(False)
                else:
                    TunHelperClient.clear_apt_proxy()
            if hasattr(self, 'pip_toggle') and isValid(self.pip_toggle):
                if self.pip_toggle.isChecked():
                    self.pip_toggle.setChecked(False)
                else:
                    TunHelperClient.clear_pip_proxy()

            self.signals.route.emit("Not connected")
            self.signals.connected.emit(False)
            self.add_log("Disconnected. Network configuration restored.")
        finally:
            self.tun_manual_stop = False
            self._disconnecting = False

    def full_cleanup(self):
        if getattr(self, '_cleaning_up', False):
            return
        self._cleaning_up = True
        self._reconnect_cancel.set()
        try:
            try:
                TunHelperClient.stop_tunnel()
            except Exception:
                pass
            if self.tun_process:
                try:
                    self.tun_process.terminate()
                    self.tun_process.wait(timeout=1)
                except Exception:
                    try:
                        self.tun_process.kill()
                    except Exception:
                        pass
                self.tun_process = None
            if self.tunnel:
                try:
                    self.tunnel.stop()
                except Exception:
                    pass
                self.tunnel = None
            if self.transport:
                try:
                    self.transport.close()
                except Exception:
                    pass
                self.transport = None
            try:
                GnomeProxy.disable()
            except Exception:
                pass
            try:
                TunHelperClient.clear_apt_proxy()
                TunHelperClient.clear_pip_proxy()
            except Exception:
                pass
            if QApplication.instance() is not None:
                try:
                    for attr in ('proxy_toggle', 'apt_toggle', 'pip_toggle'):
                        w = getattr(self, attr, None)
                        if w and isValid(w):
                            w.blockSignals(True)
                            w.setChecked(False)
                            w.blockSignals(False)
                    if hasattr(self, 'connect_btn') and isValid(self.connect_btn):
                        self.connect_btn.setEnabled(True)
                    if hasattr(self, 'reconnect_btn') and isValid(self.reconnect_btn):
                        self.reconnect_btn.setEnabled(False)
                    if hasattr(self, 'disconnect_btn') and isValid(self.disconnect_btn):
                        self.disconnect_btn.setEnabled(False)
                    self.set_status('Disconnected')
                except Exception:
                    pass
        finally:
            self.connecting = False
            self.tun_manual_stop = False
            self._cleaning_up = False

    # ── Proxy toggles ──────────────────────────────────────────────────────

    def toggle_system_proxy(self, on):
        try:
            if on:
                host = self.system_host.text().strip()
                port = self.system_port.value()
                mode = self.system_mode.currentText()
                GnomeProxy.apply(host, port, mode)
                self._proxy_card.set_value('ON')
                self._proxy_card.set_color('#00e5a0')
                self.add_log(f"GNOME proxy ON: {host}:{port}")
            else:
                GnomeProxy.disable()
                self._proxy_card.set_value('OFF')
                self._proxy_card.set_color('#5a6a80')
                self.add_log("GNOME proxy OFF.")
        except Exception as e:
            self.proxy_toggle.blockSignals(True)
            self.proxy_toggle.setChecked(not on)
            self.proxy_toggle.blockSignals(False)
            QMessageBox.critical(self, 'Proxy Error', str(e))

    def toggle_apt_proxy(self, on):
        try:
            if on:
                host = self.system_host.text().strip()
                port = self.system_port.value()
                TunHelperClient.set_apt_proxy(host, port)
                self.add_log(f"APT proxy ON: {host}:{port}")
            else:
                TunHelperClient.clear_apt_proxy()
                self.add_log("APT proxy OFF.")
        except Exception as e:
            self.apt_toggle.blockSignals(True)
            self.apt_toggle.setChecked(not on)
            self.apt_toggle.blockSignals(False)
            QMessageBox.critical(self, 'APT Proxy Error', str(e))

    def toggle_pip_proxy(self, on):
        try:
            if on:
                host = self.system_host.text().strip()
                port = self.system_port.value()
                scheme = 'https' if self.system_mode.currentText() == 'HTTPS' else 'http'
                TunHelperClient.set_pip_proxy(host, port, scheme)
                self.add_log(f"pip proxy ON: {scheme}://{host}:{port}")
            else:
                TunHelperClient.clear_pip_proxy()
                self.add_log("pip proxy OFF.")
        except Exception as e:
            self.pip_toggle.blockSignals(True)
            self.pip_toggle.setChecked(not on)
            self.pip_toggle.blockSignals(False)
            QMessageBox.critical(self, 'pip Proxy Error', str(e))

    # ── UI state updates ───────────────────────────────────────────────────

    def connection_changed(self, on: bool):
        self.connect_btn.setEnabled(not on)
        self.disconnect_btn.setEnabled(on)
        if hasattr(self, 'reconnect_btn') and isValid(self.reconnect_btn):
            self.reconnect_btn.setEnabled(on)
        if on:
            self._orb.set_state('connected')
            self._status_lbl.setText('Connected')
            self._status_lbl.setStyleSheet('color: #00e5a0; font-size: 15px; font-weight: 600;')
            self._session_start = time.monotonic()
            self._session_down = 0.0
            self._session_up = 0.0
            self._uptime_timer.start(1000)
        else:
            self._orb.set_state('disconnected')
            self._status_lbl.setText('Disconnected')
            self._status_lbl.setStyleSheet('color: #5a6a80; font-size: 15px; font-weight: 600;')
            self._uptime_timer.stop()
            self._uptime_card.set_value('—')
            self._uptime_card.set_color('#e8f0fb')

    def _tick_uptime(self):
        if self._session_start is not None:
            elapsed = int(time.monotonic() - self._session_start)
            self.signals.uptime_tick.emit(elapsed)

    def _update_uptime_display(self, seconds: int):
        h, rem = divmod(seconds, 3600)
        m, s = divmod(rem, 60)
        self._uptime_card.set_value(f"{h:02d}:{m:02d}:{s:02d}")
        self._uptime_card.set_color('#00e5a0')

    def update_route_label(self, val: str):
        self._route_card.set_value(val)

    def set_status(self, msg: str):
        if QThread.currentThread() != self.thread():
            self.signals.status.emit(str(msg))
            return
        if hasattr(self, '_status_lbl') and isValid(self._status_lbl):
            self._status_lbl.setText(msg)

    def refresh_speed(self):
        now = time.monotonic()
        counters = psutil.net_io_counters()
        dt = max(now - self.prev_time, 0.001)
        down = (counters.bytes_recv - self.previous_rx) / dt
        up = (counters.bytes_sent - self.previous_tx) / dt
        self.previous_rx = counters.bytes_recv
        self.previous_tx = counters.bytes_sent
        self.prev_time = now

        if self._session_start is not None:
            self._session_down += down * dt
            self._session_up += up * dt

        ds, us = self.fmt_speed(down), self.fmt_speed(up)
        self._bw_down_lbl.setText(f"● ↓ {ds}")
        self._bw_up_lbl.setText(f"● ↑ {us}")
        self._down_card.set_value(ds)
        self._up_card.set_value(us)
        self._sess_down_card.set_value(self.fmt_bytes(self._session_down))
        self._sess_up_card.set_value(self.fmt_bytes(self._session_up))
        self._chart.push(down, up)
        self.tray.setToolTip(f"NetMod | ↓ {ds} | ↑ {us}")

    @staticmethod
    def fmt_speed(v: float) -> str:
        for unit in ['B/s', 'KB/s', 'MB/s', 'GB/s']:
            if v < 1024:
                return f"{v:.1f} {unit}"
            v /= 1024
        return f"{v:.1f} GB/s"

    @staticmethod
    def fmt_bytes(v: float) -> str:
        for unit in ['B', 'KB', 'MB', 'GB']:
            if v < 1024:
                return f"{v:.1f} {unit}"
            v /= 1024
        return f"{v:.1f} GB"

    def show_from_tray(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def tray_activated(self, reason):
        if reason in (QSystemTrayIcon.Trigger, QSystemTrayIcon.DoubleClick):
            if self.isVisible():
                self.hide()
            else:
                self.show_from_tray()

    def add_log(self, msg: str):
        logging.info(msg)
        if QThread.currentThread() != self.thread():
            self.signals.log.emit(str(msg))
            return
        if hasattr(self, 'log_view') and isValid(self.log_view):
            self.log_view.append(f"{time.strftime('%H:%M:%S')}  {msg}")

    def closeEvent(self, event):
        # Minimize to system tray silently without prompting
        event.ignore()
        self.hide()

    def quit_app(self):
        self.full_cleanup()
        QApplication.quit()

    @staticmethod
    def _proc_start_time(pid: int) -> str:
        try:
            raw = Path(f'/proc/{pid}/stat').read_text()
            return raw[raw.rfind(')') + 2:].split()[19]
        except Exception:
            return ''


def setup_single_instance(window: NetMod) -> socket.socket | None:
    uid = os.getuid()
    sock_path = f"/run/user/{uid}/netmod-gui.sock"
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(sock_path)
        s.sendall(b"SHOW\n")
        s.close()
        sys.exit(0)
    except (FileNotFoundError, ConnectionRefusedError, socket.error):
        try:
            os.unlink(sock_path)
        except OSError:
            pass

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(sock_path)
    os.chmod(sock_path, 0o600)
    server.listen(5)

    def listen_ipc():
        while True:
            try:
                conn, _ = server.accept()
                msg = conn.recv(1024)
                if b"SHOW" in msg:
                    QTimer.singleShot(0, window.show_from_tray)
                conn.close()
            except Exception:
                break

    t = threading.Thread(target=listen_ipc, daemon=True)
    t.start()
    return server


def main():
    app = QApplication(sys.argv)
    app.setApplicationName('NetMod')
    app.setQuitOnLastWindowClosed(False)

    win = NetMod()
    app.aboutToQuit.connect(win.full_cleanup)
    atexit.register(win.full_cleanup)

    def handle_signal(sig, frame):
        win.full_cleanup()
        sys.exit(0)

    try:
        signal.signal(signal.SIGINT, handle_signal)
        signal.signal(signal.SIGTERM, handle_signal)
    except Exception:
        pass

    server_sock = setup_single_instance(win)
    win.show()
    exit_code = app.exec()
    win.full_cleanup()
    if server_sock:
        try:
            server_sock.close()
            os.unlink(f"/run/user/{os.getuid()}/netmod-gui.sock")
        except Exception:
            pass
    sys.exit(exit_code)


if __name__ == '__main__':
    main()
