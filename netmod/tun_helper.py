#!/usr/bin/env python3
"""
NetMod 2.2 Privileged Network & Tunnel Helper.
Installed root-owned at /usr/local/libexec/netmod-tun-helper.

Manages:
- System-wide SOCKS-to-TUN tunneling using tun2socks (netmod0)
- Native OpenSSH point-to-point TUN (tun0)
- Pinned routes to remote endpoints to prevent routing loops
- System routing via split-default routes (0.0.0.0/1 & 128.0.0.0/1)
- Leak-safe DNS configuration via systemd-resolved (resolvectl)
- IPv6 leak prevention route
- Safe management of APT and pip proxy configuration files
- Recovery of network and DNS configuration on crash or reboot
- UNIX domain socket daemon mode (/run/netmod/netmod.sock)
"""

from __future__ import annotations

import base64
import fcntl
import grp
import ipaddress
import json
import os
import pwd
import re
import select
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

STATE_FILE = Path('/run/netmod/state.json')
LEGACY_STATE_FILE = Path('/run/netmod-tun-state.json')
BACKUP_STATE_FILE = Path('/var/lib/netmod/proxy-config-backup.json')
LOCK_FILE = Path('/run/netmod-tun.lock')
SOCKET_PATH = Path('/run/netmod/netmod.sock')

_child_process: subprocess.Popen | None = None
_active_state: dict | None = None
_stopping: bool = False


def say(msg: str) -> None:
    print(msg, flush=True)


def run_cmd(args: list[str], check: bool = True, capture: bool = True) -> str:
    p = subprocess.run(
        args,
        text=True,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.PIPE if capture else subprocess.DEVNULL,
    )
    if check and p.returncode != 0:
        err = (p.stderr or p.stdout or f"Command failed: {args[0]}").strip()
        raise RuntimeError(err)
    return p.stdout.strip() if capture else ''


def read_proc_starttime(pid: int) -> str | None:
    try:
        raw = Path(f'/proc/{pid}/stat').read_text()
        tail = raw[raw.rfind(')') + 2:].split()
        return tail[19]
    except Exception:
        return None


def is_owner_alive(pid: int, expected_start: str) -> bool:
    if pid <= 1:
        return False
    return read_proc_starttime(pid) == str(expected_start)


def write_private_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump(data, f, indent=2)
    os.chmod(path, 0o600)


def save_state(state: dict) -> None:
    tmp = STATE_FILE.with_suffix('.tmp')
    write_private_json(tmp, state)
    tmp.replace(STATE_FILE)


def resolve_ipv4(host: str) -> str:
    try:
        ipaddress.IPv4Address(host)
        return host
    except ValueError:
        pass
    try:
        return socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except Exception as exc:
        raise RuntimeError(f"Could not resolve IPv4 address for {host}: {exc}") from exc


def safe_host(value: str, label: str) -> str:
    val = str(value).strip()
    if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*', val):
        raise RuntimeError(f"Invalid {label}; use a valid hostname or IP address.")
    return val


def find_tun2socks() -> str:
    candidates = [
        '/usr/local/bin/tun2socks',
        '/usr/local/libexec/tun2socks',
        '/usr/bin/tun2socks',
        str(Path(__file__).parent.parent / 'bin' / 'tun2socks'),
    ]
    for c in candidates:
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    found = shutil.which('tun2socks')
    if found:
        return found
    raise RuntimeError(
        "tun2socks binary not found. Run ./install.sh or place tun2socks in /usr/local/bin/tun2socks."
    )


def strip_proxy_config_files(state: dict, home: str) -> None:
    candidates = [Path('/etc/apt/apt.conf')]
    apt_dir = Path('/etc/apt/apt.conf.d')
    if apt_dir.is_dir():
        candidates.extend(sorted(apt_dir.iterdir()))
    candidates.extend([Path('/etc/pip.conf'), Path('/etc/xdg/pip/pip.conf'), Path('/etc/environment')])
    candidates.extend([
        Path(home) / '.config/pip/pip.conf',
        Path(home) / '.pip/pip.conf',
        Path(home) / '.local/share/netmod/.venv/pip.conf',
    ])
    apt_re = re.compile(rb'(?im)^\s*Acquire::(?:http|https|ftp)::Proxy(?:-Auto-Detect)?\s+[^\r\n]*(?:\r?\n|$)')
    pip_re = re.compile(rb'(?im)^\s*proxy\s*=\s*[^\r\n]*(?:\r?\n|$)')
    env_re = re.compile(rb'(?im)^\s*(?:export\s+)?(?:http_proxy|https_proxy|all_proxy|ftp_proxy|no_proxy|pip_proxy)\s*=.*(?:\r?\n|$)')

    state.setdefault('proxy_files', [])
    seen = set()
    for path in candidates:
        try:
            if str(path) in seen or not path.is_file() or path.is_symlink():
                continue
            seen.add(str(path))
            # Clean up 0-byte or invalid-extension leftover files in /etc/apt/apt.conf.d/
            if str(path).startswith('/etc/apt/apt.conf.d/'):
                if any(path.name.endswith(ext) for ext in ('.backup', '.disabled', '.save', '~', '.tmp')) or path.stat().st_size == 0 or '95netmod-bootstrap' in path.name:
                    path.unlink(missing_ok=True)
                    continue
            raw = path.read_bytes()
            if path.name == 'pip.conf' or '/pip/' in str(path):
                cleaned = pip_re.sub(b'', raw)
            elif str(path).startswith('/etc/apt/'):
                cleaned = apt_re.sub(b'', raw)
            else:
                cleaned = env_re.sub(b'', raw)
            if cleaned == raw:
                continue

            st = path.stat()
            backup = {
                'path': str(path),
                'data': base64.b64encode(raw).decode('ascii'),
                'mode': st.st_mode & 0o7777,
                'uid': st.st_uid,
                'gid': st.st_gid,
            }
            state['proxy_files'].append(backup)
            BACKUP_STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(BACKUP_STATE_FILE.parent, 0o700)
            write_private_json(BACKUP_STATE_FILE, {'proxy_files': state['proxy_files']})
            save_state(state)

            tmp = path.with_name(path.name + '.netmod-tmp')
            tmp.write_bytes(cleaned)
            os.chmod(tmp, backup['mode'])
            os.chown(tmp, backup['uid'], backup['gid'])
            os.replace(tmp, path)
            say(f"INFO: Temporarily suspended proxy settings in {path}.")
        except Exception as exc:
            say(f"WARNING: Could not temporarily adjust proxy file {path}: {exc}")


def restore_proxy_config_files(state: dict) -> None:
    failed = False
    for backup in reversed(state.get('proxy_files', [])):
        path = Path(backup['path'])
        try:
            content = base64.b64decode(backup.get('data', ''))
            # Avoid restoring invalid-extension, NetMod-managed, or empty files in /etc/apt/apt.conf.d/
            if str(path).startswith('/etc/apt/apt.conf.d/'):
                if any(path.name.endswith(ext) for ext in ('.backup', '.disabled', '.save', '~', '.tmp')) or not content or 'netmod' in path.name:
                    path.unlink(missing_ok=True)
                    continue
            if b"Managed by NetMod" in content:
                path.unlink(missing_ok=True)
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(path.name + '.netmod-restore')
            tmp.write_bytes(content)
            os.chmod(tmp, int(backup['mode']))
            os.chown(tmp, int(backup['uid']), int(backup['gid']))
            os.replace(tmp, path)
            say(f"INFO: Restored original proxy settings in {path}.")
        except Exception as exc:
            failed = True
            say(f"WARNING: Could not restore {path}: {exc}")
    if not failed:
        try:
            BACKUP_STATE_FILE.unlink(missing_ok=True)
        except Exception:
            pass


NFT_TABLE = 'netmod_quic'


def block_quic(tun_if: str) -> None:
    """
    Reject UDP/443 (QUIC / HTTP-3) leaving through the tunnel.

    SSH can only carry TCP, so QUIC packets have nowhere to go. If they are silently
    dropped, browsers wait for the QUIC handshake to time out before falling back to
    TCP, which shows up as repeated multi-second stalls on YouTube. An immediate ICMP
    port-unreachable makes them fall back to TCP at once.
    """
    nft = shutil.which('nft') or '/usr/sbin/nft'
    try:
        run_cmd([nft, 'delete', 'table', 'inet', NFT_TABLE], check=False)
        run_cmd([nft, 'add', 'table', 'inet', NFT_TABLE])
        run_cmd([nft, 'add', 'chain', 'inet', NFT_TABLE, 'out',
                 '{ type filter hook output priority 0 ; policy accept ; }'])
        run_cmd([nft, 'add', 'rule', 'inet', NFT_TABLE, 'out',
                 'oifname', tun_if, 'udp', 'dport', '443', 'reject'])
        say("INFO: QUIC (UDP/443) is rejected on the tunnel so browsers fall back to TCP immediately.")
    except Exception as exc:
        say(f"WARNING: could not install QUIC reject rule ({exc}). "
            "If YouTube stalls, disable QUIC in the browser (chrome://flags/#enable-quic).")


def unblock_quic() -> None:
    try:
        nft = shutil.which('nft') or '/usr/sbin/nft'
        run_cmd([nft, 'delete', 'table', 'inet', NFT_TABLE], check=False)
    except Exception:
        pass


def restore_network_state(state: dict) -> None:
    child_pid = state.get('child_pid') or state.get('ssh_pid')
    if child_pid:
        try:
            os.killpg(int(child_pid), signal.SIGTERM)
            time.sleep(0.3)
        except Exception:
            pass
        try:
            os.kill(int(child_pid), signal.SIGTERM)
        except Exception:
            pass

    ip = '/usr/sbin/ip'
    tun_if = state.get('tun_if', 'netmod0')

    unblock_quic()

    # Remove system routes installed for the tunnel
    run_cmd([ip, '-4', 'route', 'del', '0.0.0.0/1', 'dev', tun_if], check=False)
    run_cmd([ip, '-4', 'route', 'del', '128.0.0.0/1', 'dev', tun_if], check=False)
    run_cmd([ip, '-4', 'route', 'del', 'default', 'dev', tun_if], check=False)
    run_cmd([ip, '-6', 'route', 'del', 'unreachable', 'default', 'metric', '1'], check=False)

    # Remove pinned route to remote SSH endpoint
    pinned_ip = state.get('pinned_ip')
    if pinned_ip:
        run_cmd([ip, '-4', 'route', 'del', f"{pinned_ip}/32"], check=False)
        run_cmd([ip, '-4', 'route', 'del', pinned_ip], check=False)
        for line in state.get('old_host_routes', []):
            run_cmd([ip, '-4', 'route', 'add', *shlex.split(line)], check=False)

    # Restore default routes if they were replaced (used in native TUN mode)
    if state.get('old_default4'):
        run_cmd([ip, '-4', 'route', 'flush', 'default'], check=False)
        for line in state.get('old_default4', []):
            run_cmd([ip, '-4', 'route', 'add', *shlex.split(line)], check=False)
    if state.get('old_default6'):
        run_cmd([ip, '-6', 'route', 'flush', 'default'], check=False)
        for line in state.get('old_default6', []):
            run_cmd([ip, '-6', 'route', 'add', *shlex.split(line)], check=False)

    # Revert DNS settings via systemd-resolved
    try:
        run_cmd(['resolvectl', 'revert', tun_if], check=False)
        run_cmd(['resolvectl', 'flush-caches'], check=False)
    except Exception:
        pass

    # Tear down TUN interface
    try:
        run_cmd([ip, 'link', 'set', tun_if, 'down'], check=False)
        run_cmd([ip, 'link', 'delete', tun_if], check=False)
    except Exception:
        pass

    # Restore proxy configuration files
    proxy_state = state
    if BACKUP_STATE_FILE.exists():
        try:
            proxy_state = json.loads(BACKUP_STATE_FILE.read_text())
        except Exception:
            pass
    restore_proxy_config_files(proxy_state)

    try:
        STATE_FILE.unlink(missing_ok=True)
        LEGACY_STATE_FILE.unlink(missing_ok=True)
    except Exception:
        pass
    say("INFO: Network configuration, routing, and DNS safely restored.")


def recover_stale_state() -> None:
    for f in (STATE_FILE, LEGACY_STATE_FILE):
        if f.exists():
            try:
                st = json.loads(f.read_text())
                restore_network_state(st)
                say(f"INFO: Recovered and cleaned up state from {f}.")
            except Exception as e:
                say(f"WARNING: Recovery error from {f}: {e}")
    # Also clean up any stale netmod0 interface and routes
    run_cmd(['/usr/sbin/ip', '-4', 'route', 'del', '0.0.0.0/1', 'dev', 'netmod0'], check=False)
    run_cmd(['/usr/sbin/ip', '-4', 'route', 'del', '128.0.0.0/1', 'dev', 'netmod0'], check=False)
    run_cmd(['/usr/sbin/ip', '-6', 'route', 'del', 'unreachable', 'default', 'metric', '1'], check=False)
    run_cmd(['/usr/sbin/ip', 'link', 'delete', 'netmod0'], check=False)


def handle_signals(signum, frame) -> None:
    global _stopping, _child_process
    _stopping = True
    if _child_process and _child_process.poll() is None:
        try:
            os.killpg(_child_process.pid, signal.SIGTERM)
        except Exception:
            try:
                _child_process.terminate()
            except Exception:
                pass


def start_socks_tun(cfg: dict, uid: int) -> None:
    """Start system-wide TUN using tun2socks connected to local SOCKS5 proxy."""
    global _child_process, _active_state, _stopping
    ip = '/usr/sbin/ip'
    tun_if = cfg.get('tun_if', 'netmod0')
    socks_host = cfg.get('socks_host', '127.0.0.1')
    socks_port = int(cfg.get('socks_port', 10808))
    dns_ip = cfg.get('dns', '1.1.1.1')
    block_ipv6 = bool(cfg.get('block_ipv6', True))
    remote_host = cfg.get('remote_host') or cfg.get('ssh_host', '')

    tun2socks_bin = find_tun2socks()
    say(f"INFO: Using tun2socks binary at {tun2socks_bin}")

    pinned_ip = resolve_ipv4(remote_host)
    say(f"INFO: Resolved remote endpoint {remote_host} to {pinned_ip}")

    # Determine physical default route interface and gateway for route pinning
    route_get = run_cmd([ip, '-4', 'route', 'get', pinned_ip]).split()
    try:
        phys_dev = route_get[route_get.index('dev') + 1]
    except Exception:
        raise RuntimeError(f"Could not determine physical outgoing device for {pinned_ip}")
    phys_via = route_get[route_get.index('via') + 1] if 'via' in route_get else None
    phys_src = route_get[route_get.index('src') + 1] if 'src' in route_get else None

    # Check for stale interface
    if run_cmd([ip, 'link', 'show', tun_if], check=False):
        run_cmd([ip, 'link', 'delete', tun_if], check=False)

    old_host_routes = run_cmd([ip, '-4', 'route', 'show', 'exact', f"{pinned_ip}/32"], check=False).splitlines()

    state = {
        'mode': 'socks_tun',
        'tun_if': tun_if,
        'pinned_ip': pinned_ip,
        'old_host_routes': old_host_routes,
        'dns_ip': dns_ip,
        'block_ipv6': block_ipv6,
    }
    _active_state = state
    save_state(state)

    caller_home = str(Path(pwd.getpwuid(uid).pw_dir).resolve()) if uid >= 0 else '/root'
    strip_proxy_config_files(state, caller_home)

    # Pin the route to the remote SSH server via physical gateway
    pin_cmd = [ip, '-4', 'route', 'replace', f"{pinned_ip}/32"]
    if phys_via:
        pin_cmd += ['via', phys_via]
    pin_cmd += ['dev', phys_dev]
    if phys_src:
        pin_cmd += ['src', phys_src]
    run_cmd(pin_cmd)
    say(f"INFO: Pinned route to {pinned_ip}/32 via dev {phys_dev}.")

    # Launch tun2socks with tcp-auto-tuning and standard 1500 MTU for optimal download throughput
    t2s_args = [
        tun2socks_bin,
        '--device', f"tun://{tun_if}",
        '--proxy', f"socks5://{socks_host}:{socks_port}",
        '--loglevel', 'warn',
        '--tcp-auto-tuning',
        '--mtu', '1500',
    ]
    if socks_host not in ('127.0.0.1', 'localhost', '::1') and phys_dev:
        t2s_args.extend(['--interface', phys_dev])
    say(f"INFO: Launching tun2socks on {tun_if} -> socks5://{socks_host}:{socks_port}...")
    _child_process = subprocess.Popen(
        t2s_args,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        start_new_session=True,
    )
    state['child_pid'] = _child_process.pid
    save_state(state)

    def log_t2s():
        if not _child_process.stdout:
            return
        for ln in iter(_child_process.stdout.readline, ''):
            l = ln.strip()
            if not l:
                continue
            # Suppress per-packet UDP/TCP logs from flooding UI
            if any(k in l for k in ('[UDP]', '[TCP]', 'tunnel/udp.go', 'tunnel/tcp.go', 'caller":"tunnel/')):
                continue
            say(f"tun2socks: {l}")

    threading.Thread(target=log_t2s, daemon=True).start()

    # Wait for the tun interface to appear
    deadline = time.monotonic() + 10
    interface_ready = False
    while time.monotonic() < deadline:
        if _child_process.poll() is not None:
            out = _child_process.stdout.read() if _child_process.stdout else ''
            raise RuntimeError(f"tun2socks exited prematurely: {out}")
        if run_cmd([ip, 'link', 'show', tun_if], check=False):
            interface_ready = True
            break
        time.sleep(0.2)

    if not interface_ready:
        raise RuntimeError(f"Timed out waiting for tunnel interface {tun_if} to be created by tun2socks.")

    # Configure interface and IP with 1500 MTU
    run_cmd([ip, 'link', 'set', 'dev', tun_if, 'mtu', '1500', 'up'])
    run_cmd([ip, '-4', 'addr', 'replace', '198.18.0.1/15', 'dev', tun_if])

    # Install split default routes (0.0.0.0/1 and 128.0.0.0/1)
    run_cmd([ip, '-4', 'route', 'replace', '0.0.0.0/1', 'dev', tun_if])
    run_cmd([ip, '-4', 'route', 'replace', '128.0.0.0/1', 'dev', tun_if])

    # Configure IPv6 leak protection
    if block_ipv6:
        run_cmd([ip, '-6', 'route', 'replace', 'unreachable', 'default', 'metric', '1'], check=False)
        say("INFO: Blocked IPv6 default route to prevent IPv6 traffic leakage outside tunnel.")

    block_quic(tun_if)

    # Configure DNS via systemd-resolved
    try:
        run_cmd(['resolvectl', 'dns', tun_if, dns_ip])
        run_cmd(['resolvectl', 'domain', tun_if, '~.'])
        run_cmd(['resolvectl', 'default-route', tun_if, 'yes'])
        run_cmd(['resolvectl', 'flush-caches'], check=False)
        say(f"INFO: Configured system DNS for {tun_if} -> {dns_ip} with default route domain '~.'")
    except Exception as exc:
        say(f"WARNING: resolvectl configuration warning: {exc}")

    say(f"READY {tun_if}")

    owner_pid = int(cfg.get('owner_pid', -1))
    owner_start = str(cfg.get('owner_start', ''))

    # Monitor child and owner
    while _child_process.poll() is None and not _stopping:
        if owner_pid > 1 and owner_start:
            if not is_owner_alive(owner_pid, owner_start):
                say("INFO: NetMod UI process terminated; shutting down tunnel.")
                break
        time.sleep(1)

    restore_network_state(state)
    _active_state = None
    say("STOPPED")


def start_native_tun(cfg: dict, uid: int) -> None:
    """Start point-to-point OpenSSH TUN (Option A) for dedicated servers with PermitTunnel."""
    global _child_process, _active_state, _stopping
    ip = '/usr/sbin/ip'
    tun_if = 'tun0'
    host = safe_host(cfg.get('ssh_host', ''), 'SSH host')
    user = safe_host(cfg.get('ssh_user', ''), 'SSH user')
    port = int(cfg.get('ssh_port', 22))
    password = str(cfg.get('ssh_pass', ''))
    local_ip = str(ipaddress.IPv4Address(cfg.get('local_ip', '10.77.0.2')))
    peer_ip = str(ipaddress.IPv4Address(cfg.get('peer_ip', '10.77.0.1')))
    dns_ip = str(ipaddress.IPv4Address(cfg.get('dns', '1.1.1.1')))
    block_ipv6 = bool(cfg.get('block_ipv6', True))

    pinned_ip = resolve_ipv4(host)
    caller_home = Path(pwd.getpwuid(uid).pw_dir).resolve() if uid >= 0 else Path('/root')
    known_hosts = str(caller_home / '.ssh' / 'known_hosts')

    route_get = run_cmd([ip, '-4', 'route', 'get', pinned_ip]).split()
    phys_dev = route_get[route_get.index('dev') + 1]
    phys_via = route_get[route_get.index('via') + 1] if 'via' in route_get else None
    phys_src = route_get[route_get.index('src') + 1] if 'src' in route_get else None

    old_default4 = [x for x in run_cmd([ip, '-4', 'route', 'show', 'default'], check=False).splitlines() if x.strip()]
    old_default6 = [x for x in run_cmd([ip, '-6', 'route', 'show', 'default'], check=False).splitlines() if x.strip()]
    old_host_routes = run_cmd([ip, '-4', 'route', 'show', 'exact', f"{pinned_ip}/32"], check=False).splitlines()

    state = {
        'mode': 'native_tun',
        'tun_if': tun_if,
        'pinned_ip': pinned_ip,
        'old_host_routes': old_host_routes,
        'old_default4': old_default4,
        'old_default6': old_default6,
        'dns_ip': dns_ip,
    }
    _active_state = state
    save_state(state)
    strip_proxy_config_files(state, str(caller_home))

    # Pin route
    pin_cmd = [ip, '-4', 'route', 'replace', f"{pinned_ip}/32"]
    if phys_via:
        pin_cmd += ['via', phys_via]
    pin_cmd += ['dev', phys_dev]
    if phys_src:
        pin_cmd += ['src', phys_src]
    run_cmd(pin_cmd)

    cmd = [
        '/usr/bin/ssh', '-F', '/dev/null', '-4', '-T', '-w', '0:0', '-p', str(port),
        '-o', 'Tunnel=point-to-point', '-o', 'StrictHostKeyChecking=yes',
        '-o', f"UserKnownHostsFile={known_hosts}",
        '-o', 'PreferredAuthentications=password,keyboard-interactive',
        '-o', 'NumberOfPasswordPrompts=1', '-o', 'ConnectTimeout=20',
        '-o', 'ServerAliveInterval=20', '-o', 'ServerAliveCountMax=3',
        f"{user}@{host}", 'sudo -n /usr/local/sbin/netmod-tun-up && exec sleep infinity',
    ]

    rfd, wfd = os.pipe()
    try:
        os.write(wfd, password.encode() + b'\n')
    finally:
        os.close(wfd)

    _child_process = subprocess.Popen(
        ['/usr/bin/sshpass', '-d', str(rfd), *cmd],
        pass_fds=(rfd,),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        start_new_session=True,
    )
    os.close(rfd)
    state['ssh_pid'] = _child_process.pid
    save_state(state)

    deadline = time.monotonic() + 30
    interface_ready = False
    while time.monotonic() < deadline:
        if _child_process.poll() is not None:
            out = _child_process.stdout.read() if _child_process.stdout else ''
            raise RuntimeError(f"Native SSH TUN connection failed: {out}")
        if run_cmd([ip, 'link', 'show', tun_if], check=False):
            interface_ready = True
            break
        time.sleep(0.3)

    if not interface_ready:
        raise RuntimeError("Timed out waiting for native tun0 interface.")

    run_cmd([ip, '-4', 'address', 'replace', f"{local_ip}/32", 'peer', peer_ip, 'dev', tun_if])
    run_cmd([ip, 'link', 'set', 'dev', tun_if, 'mtu', '1400', 'up'])
    run_cmd([ip, '-4', 'route', 'flush', 'default'])
    run_cmd([ip, '-4', 'route', 'add', 'default', 'via', peer_ip, 'dev', tun_if, 'metric', '5'])

    if block_ipv6:
        run_cmd([ip, '-6', 'route', 'flush', 'default'], check=False)
        run_cmd([ip, '-6', 'route', 'replace', 'unreachable', 'default', 'metric', '1'], check=False)

    try:
        run_cmd(['resolvectl', 'dns', tun_if, dns_ip])
        run_cmd(['resolvectl', 'domain', tun_if, '~.'])
        run_cmd(['resolvectl', 'default-route', tun_if, 'yes'])
        run_cmd(['resolvectl', 'flush-caches'], check=False)
    except Exception:
        pass

    say(f"READY {tun_if}")

    owner_pid = int(cfg.get('owner_pid', -1))
    owner_start = str(cfg.get('owner_start', ''))

    while _child_process.poll() is None and not _stopping:
        if owner_pid > 1 and owner_start and not is_owner_alive(owner_pid, owner_start):
            break
        time.sleep(1)

    restore_network_state(state)
    _active_state = None
    say("STOPPED")


def set_apt_proxy(host: str, port: int) -> int:
    host = safe_host(host, 'proxy host')
    if not (1 <= port <= 65535):
        raise ValueError("Invalid port number.")
    uri_host = f"[{host}]" if ':' in host and not host.startswith('[') else host
    uri = f"http://{uri_host}:{port}/"
    content = (
        "// Managed by NetMod. Remove this file to disable.\n"
        f"Acquire::http::Proxy \"{uri}\";\n"
        f"Acquire::https::Proxy \"{uri}\";\n"
    )
    target = Path('/etc/apt/apt.conf.d/99netmod-proxy')
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    os.chmod(target, 0o644)
    say(f"INFO: APT proxy set to {host}:{port}")
    return 0


def clear_apt_proxy() -> int:
    for target in [
        Path('/etc/apt/apt.conf.d/99netmod-proxy'),
        Path('/etc/apt/apt.conf.d/95netmod-bootstrap'),
        Path('/etc/apt/apt.conf.d/95netmod-bootstrap.backup'),
        Path('/etc/apt/apt.conf.d/95netmod-bootstrap.disabled'),
    ]:
        if target.exists():
            target.unlink(missing_ok=True)
            say(f"INFO: Removed {target.name}.")
    for stale in Path('/etc/apt/apt.conf.d').glob('*netmod*'):
        stale.unlink(missing_ok=True)
    return 0


def set_pip_proxy(host: str, port: int, scheme: str = 'http') -> int:
    host = safe_host(host, 'proxy host')
    if not (1 <= port <= 65535):
        raise ValueError("Invalid port number.")
    scheme = 'https' if scheme.lower() == 'https' else 'http'
    uri_host = f"[{host}]" if ':' in host and not host.startswith('[') else host
    content = (
        "# Managed by NetMod\n"
        "[global]\n"
        f"proxy = {scheme}://{uri_host}:{port}\n"
        "timeout = 60\n"
        "retries = 3\n"
    )
    target = Path('/etc/pip.conf')
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    os.chmod(target, 0o644)
    say(f"INFO: System pip proxy set to {scheme}://{host}:{port}")
    return 0


def clear_pip_proxy() -> int:
    for target in [Path('/etc/pip.conf'), Path('/etc/xdg/pip/pip.conf')]:
        if target.exists():
            try:
                if "Managed by NetMod" in target.read_text():
                    target.unlink(missing_ok=True)
                    say(f"INFO: Removed NetMod pip proxy configuration from {target}.")
            except Exception:
                pass
    return 0


def run_daemon() -> None:
    """Daemon mode listening on UNIX domain socket for GUI commands."""
    SOCKET_PATH.parent.mkdir(parents=True, exist_ok=True)
    try:
        SOCKET_PATH.unlink(missing_ok=True)
    except OSError:
        pass

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(SOCKET_PATH))
    try:
        netmod_gid = grp.getgrnam("netmod").gr_gid
    except KeyError as exc:
        srv.close()
        SOCKET_PATH.unlink(missing_ok=True)
        raise RuntimeError("The 'netmod' group is missing. Re-run the NetMod system installer.") from exc
    os.chown(SOCKET_PATH, 0, netmod_gid)
    os.chmod(SOCKET_PATH, 0o660)
    srv.listen(5)
    say(f"NetMod daemon listening on {SOCKET_PATH}")

    def handle_client(conn: socket.socket):
        try:
            # Check client credentials
            creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct_ucred_size())
            pid, uid, gid = parse_ucred(creds)
            try:
                allowed_gid = grp.getgrnam("netmod").gr_gid
                peer = pwd.getpwuid(uid)
                peer_groups = os.getgrouplist(peer.pw_name, peer.pw_gid)
            except (KeyError, OSError) as exc:
                raise PermissionError("Unable to verify NetMod client group membership.") from exc
            if uid != 0 and allowed_gid not in peer_groups:
                raise PermissionError("Client is not a member of the netmod group.")
            say(f"Authorised client connected: pid={pid}, uid={uid}")

            buf = b""
            while b"\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk

            line = buf.decode('utf-8', errors='replace').strip()
            req = json.loads(line)
            action = req.get('action')

            resp = {'ok': True}
            if action == 'start':
                cfg = req.get('config', {})
                # Execute start in this thread
                start_tunnel_entry(cfg, uid, conn)
                return
            elif action == 'stop':
                recover_stale_state()
                resp['message'] = 'stopped'
            elif action == 'status':
                active = STATE_FILE.exists()
                resp['active'] = active
            elif action == 'set_apt_proxy':
                set_apt_proxy(req['host'], req['port'])
            elif action == 'clear_apt_proxy':
                clear_apt_proxy()
            elif action == 'set_pip_proxy':
                set_pip_proxy(req['host'], req['port'], req.get('scheme', 'http'))
            elif action == 'clear_pip_proxy':
                clear_pip_proxy()
            else:
                resp = {'ok': False, 'error': f"Unknown action: {action}"}

            conn.sendall(json.dumps(resp).encode() + b"\n")
        except Exception as exc:
            say(f"Daemon client error: {exc}")
            try:
                conn.sendall(json.dumps({'ok': False, 'error': str(exc)}).encode() + b"\n")
            except Exception:
                pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    while True:
        try:
            conn, _ = srv.accept()
            t = threading.Thread(target=handle_client, args=(conn,), daemon=True)
            t.start()
        except Exception as e:
            time.sleep(0.5)


def struct_ucred_size() -> int:
    import struct
    return struct.calcsize('3i')


def parse_ucred(data: bytes) -> tuple[int, int, int]:
    import struct
    return struct.unpack('3i', data)


def start_tunnel_entry(cfg: dict, uid: int, client_sock: socket.socket | None = None) -> None:
    mode = cfg.get('mode', 'socks_tun')
    if mode == 'native_tun':
        start_native_tun(cfg, uid)
    else:
        start_socks_tun(cfg, uid)


def main() -> int:
    signal.signal(signal.SIGTERM, handle_signals)
    signal.signal(signal.SIGINT, handle_signals)

    if len(sys.argv) >= 2 and sys.argv[1] == 'daemon':
        if os.geteuid() != 0:
            say("ERROR: Daemon must run as root.")
            return 1
        run_daemon()
        return 0

    if len(sys.argv) >= 2 and sys.argv[1] == 'recover':
        if os.geteuid() != 0:
            say("ERROR: Recover must run as root.")
            return 1
        recover_stale_state()
        return 0

    if len(sys.argv) >= 2 and sys.argv[1] == 'stop':
        if os.geteuid() != 0:
            say("ERROR: Stop must run as root.")
            return 1
        recover_stale_state()
        return 0

    if len(sys.argv) >= 4 and sys.argv[1] == 'set-apt-proxy':
        if os.geteuid() != 0:
            say("ERROR: Must run as root.")
            return 1
        return set_apt_proxy(sys.argv[2], int(sys.argv[3]))

    if len(sys.argv) >= 2 and sys.argv[1] == 'clear-apt-proxy':
        if os.geteuid() != 0:
            say("ERROR: Must run as root.")
            return 1
        return clear_apt_proxy()

    if len(sys.argv) >= 4 and sys.argv[1] == 'set-pip-proxy':
        if os.geteuid() != 0:
            say("ERROR: Must run as root.")
            return 1
        scheme = sys.argv[4] if len(sys.argv) >= 5 else 'http'
        return set_pip_proxy(sys.argv[2], int(sys.argv[3]), scheme)

    if len(sys.argv) >= 2 and sys.argv[1] == 'clear-pip-proxy':
        if os.geteuid() != 0:
            say("ERROR: Must run as root.")
            return 1
        return clear_pip_proxy()

    if len(sys.argv) >= 3 and sys.argv[1] == 'start':
        config_path = Path(sys.argv[2])
        if not config_path.is_file():
            say(f"ERROR: Configuration file not found: {config_path}")
            return 1

        uid = int(os.environ.get('PKEXEC_UID', os.environ.get('SUDO_UID', os.getuid())))
        cfg = json.loads(config_path.read_text())
        try:
            config_path.unlink(missing_ok=True)
        except OSError:
            pass

        try:
            start_tunnel_entry(cfg, uid)
            return 0
        except Exception as exc:
            say(f"ERROR: {exc}")
            recover_stale_state()
            return 1

    say("Usage: netmod-tun-helper start CONFIG | stop | recover | daemon | set-apt-proxy | clear-apt-proxy")
    return 2


if __name__ == '__main__':
    sys.exit(main())
