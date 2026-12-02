"""
NetMod network core (Qt-free so it can be unit-tested headless).

apply_transport_limits
    Paramiko forces an SSH re-key after 2**29 bytes (512 MiB) in either direction.
    Under heavy parallel traffic the key exchange can stall behind queued data and
    paramiko then kills the whole session with "Key-exchange timed out waiting for
    key negotiation" (reproduced in tests/stress_transport.py: dies at ~530 MB on
    stock settings, survives >10 GB with the limit raised).  A single 1080p/4K
    stream or a big download reaches 512 MiB quickly, so this looks like a random
    connection drop.  We raise the client-side threshold to 64 GiB, which matches
    OpenSSH's own default for AES ciphers; servers can still re-key on their terms.

TlsBridge
    Paramiko writes to its socket from many threads while its reader thread reads.
    ssl.SSLSocket (OpenSSL) must not be used by two threads at once.  Reproduced in
    tests/stress_transport.py: with a raw SSLSocket on the heavily-writing side the
    SSH session died at random times (2 s, 11 s, 28 s in 3/3 trials) and with the
    bridge never (0 deaths, 0 failed transfers).  The bridge gives paramiko an ordinary
    socketpair end and lets ONE thread own the TLS socket.  Disable with the profile
    key "use_tls_bridge": false if it ever misbehaves.

LivenessMonitor
    paramiko's set_keepalive() sends a global request WITHOUT asking for a reply, so
    it can keep a NAT mapping warm but can never notice a black-holed connection.
    This monitor sends a request the server must answer and drops the session if the
    server has been silent for too long, so the app reconnects in ~40 s instead of
    hanging for the kernel's ~15 minute TCP timeout.

DnsTcpPool
    The SOCKS server resolves DNS-over-TCP through the SSH session.  Opening one SSH
    channel per DNS query creates bursts of short-lived channels (a YouTube page
    triggers dozens of lookups); many SSH providers rate-limit or reset sessions
    that do this.  The pool keeps a few channels open and reuses them (RFC 7766).
"""
from __future__ import annotations

import select
import socket
import ssl
import threading
import time

REKEY_LIMIT_BYTES = 2 ** 36   # 64 GiB


def apply_transport_limits(tr) -> None:
    """Common paramiko tuning for every transport NetMod creates."""
    tr.use_compression(False)   # zlib in pure Python starves the transport thread
    tr.set_keepalive(15)        # keeps NAT/DPI mappings warm; liveness is checked separately
    try:
        tr.packetizer.REKEY_BYTES = REKEY_LIMIT_BYTES
        tr.packetizer.REKEY_PACKETS = REKEY_LIMIT_BYTES
    except Exception:
        pass


class TlsBridge:
    """Single-owner TLS pump: paramiko gets a plain socketpair end; one thread owns the SSLSocket."""
    MAX_BUF = 1 << 20; READ_CHUNK = 65536; WRITE_CHUNK = 16384
    def __init__(self, tls_sock, name="netmod-tls-bridge"):
        self.tls = tls_sock
        self.app_sock, self._inner = socket.socketpair()
        for s in (self.app_sock, self._inner):
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 512 * 1024)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
            except OSError: pass
        self.error = None; self.bytes_rx = 0; self.bytes_tx = 0
        self.last_rx = time.monotonic()
        self._thread = threading.Thread(target=self._run, daemon=True, name=name)
    def start(self):
        self._thread.start(); return self.app_sock
    def rx_age(self): return time.monotonic() - self.last_rx
    def _run(self):
        tls, inner = self.tls, self._inner
        to_tls = bytearray(); to_app = bytearray()
        app_eof = tls_eof = read_wants_write = write_wants_read = False
        try:
            tls.setblocking(False); inner.setblocking(False)
            while True:
                if tls_eof and not to_app: break
                if app_eof and not to_tls: break
                rl, wl = [], []
                can_read_tls = not tls_eof and len(to_app) < self.MAX_BUF
                if can_read_tls or write_wants_read: rl.append(tls)
                if not app_eof and len(to_tls) < self.MAX_BUF: rl.append(inner)
                if to_tls or read_wants_write: wl.append(tls)
                if to_app: wl.append(inner)
                try: buffered = can_read_tls and tls.pending() > 0
                except (ssl.SSLError, OSError): buffered = False
                r, w, _ = select.select(rl, wl, [], 0 if buffered else 1.0)
                if inner in r:
                    try:
                        data = inner.recv(self.READ_CHUNK)
                        if data: to_tls += data
                        else: app_eof = True
                    except (BlockingIOError, InterruptedError): pass
                if to_tls and (tls in w or tls in r or not write_wants_read):
                    try:
                        n = tls.send(bytes(to_tls[:self.WRITE_CHUNK]))
                        if n: del to_tls[:n]; self.bytes_tx += n
                        write_wants_read = False
                    except ssl.SSLWantReadError: write_wants_read = True
                    except ssl.SSLWantWriteError: write_wants_read = False
                if can_read_tls and (tls in r or buffered or read_wants_write):
                    try:
                        data = tls.recv(self.READ_CHUNK); read_wants_write = False
                        if data:
                            to_app += data; self.bytes_rx += len(data); self.last_rx = time.monotonic()
                        else: tls_eof = True
                    except ssl.SSLWantReadError: read_wants_write = False
                    except ssl.SSLWantWriteError: read_wants_write = True
                    except ssl.SSLZeroReturnError: tls_eof = True
                if to_app:
                    try:
                        n = inner.send(bytes(to_app[:self.READ_CHUNK]))
                        if n: del to_app[:n]
                    except (BlockingIOError, InterruptedError): pass
        except (ssl.SSLError, OSError, ValueError) as exc:
            self.error = f"{type(exc).__name__}: {exc}"
        finally:
            for s in (tls, inner):
                try: s.close()
                except Exception: pass


class LivenessMonitor:
    """Active SSH liveness probing; closes the transport when the server goes silent."""

    def __init__(self, transport, interval: float = 10.0, dead_after: float = 45.0, log=None, bridge=None):
        self.tr = transport
        self.bridge = bridge
        self.interval = interval
        self.dead_after = dead_after
        self.log = log or (lambda m: None)
        self.last_ok = time.monotonic()
        self.reason: str | None = None
        self._stop = threading.Event()
        self._probing = threading.Event()
        threading.Thread(target=self._run, daemon=True, name="netmod-liveness").start()

    def stop(self) -> None:
        self._stop.set()

    def _probe(self) -> None:
        try:
            # The server answers with success OR failure; either proves it is alive.
            self.tr.global_request("keepalive@openssh.com", wait=True)
            self.last_ok = time.monotonic()
        except Exception:
            pass
        finally:
            self._probing.clear()

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            if not self.tr.is_active():
                return
            if not self._probing.is_set():
                self._probing.set()
                threading.Thread(target=self._probe, daemon=True, name="netmod-probe").start()
            silent = time.monotonic() - self.last_ok
            if self.bridge is not None:
                silent = min(silent, self.bridge.rx_age())   # busy downloads prove liveness
            if silent > self.dead_after:
                self.reason = f"SSH server stopped answering keepalives for {silent:.0f}s"
                self.log(f"Liveness: {self.reason}; dropping session to reconnect.")
                try:
                    self.tr.close()
                except Exception:
                    pass
                return


class DnsTcpPool:
    """Reuses a small set of DNS-over-TCP channels instead of one channel per query."""

    def __init__(self, opener, max_idle: int = 4, idle_ttl: float = 15.0):
        self._opener = opener          # opener((host, port)) -> channel-like object
        self._max_idle = max_idle
        self._idle_ttl = idle_ttl
        self._idle: dict[tuple, list] = {}
        self._lock = threading.Lock()
        self.opened = 0
        self.reused = 0

    @staticmethod
    def _closed(ch) -> bool:
        return bool(getattr(ch, "closed", False)) or bool(getattr(ch, "eof_received", False))

    @staticmethod
    def _quiet_close(ch) -> None:
        try:
            ch.close()
        except Exception:
            pass

    def _acquire(self, dest):
        now = time.monotonic()
        with self._lock:
            lst = self._idle.get(dest, [])
            while lst:
                ch, ts = lst.pop()
                if now - ts <= self._idle_ttl and not self._closed(ch):
                    self.reused += 1
                    return ch, True
                self._quiet_close(ch)
        ch = self._opener(dest)
        self.opened += 1
        return ch, False

    def _release(self, dest, ch) -> None:
        with self._lock:
            lst = self._idle.setdefault(dest, [])
            if len(lst) < self._max_idle and not self._closed(ch):
                lst.append((ch, time.monotonic()))
                return
        self._quiet_close(ch)

    @staticmethod
    def _read_exact(ch, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            part = ch.recv(n - len(buf))
            if not part:
                raise EOFError("DNS channel closed")
            buf.extend(part)
        return bytes(buf)

    def query(self, dest, query_bytes: bytes, timeout: float = 5.0) -> bytes:
        last_exc: Exception | None = None
        for _ in range(2):
            ch, reused = self._acquire(dest)
            try:
                ch.settimeout(timeout)
                ch.sendall(len(query_bytes).to_bytes(2, "big") + query_bytes)
                size = int.from_bytes(self._read_exact(ch, 2), "big")
                resp = self._read_exact(ch, size)
                if resp[:2] != query_bytes[:2]:
                    raise ValueError("DNS response ID mismatch")
            except Exception as exc:
                self._quiet_close(ch)
                last_exc = exc
                if reused:
                    continue   # a pooled channel may have been closed by the server; retry fresh
                raise
            self._release(dest, ch)
            return resp
        raise last_exc or RuntimeError("DNS query failed")

    def close(self) -> None:
        with self._lock:
            chans = [c for lst in self._idle.values() for c, _ in lst]
            self._idle.clear()
        for ch in chans:
            self._quiet_close(ch)


def describe_transport_death(tr) -> str:
    """Best-effort explanation of why a paramiko transport stopped."""
    parts = []
    try:
        exc = tr.get_exception()
        if exc:
            parts.append(f"{type(exc).__name__}: {exc}")
    except Exception:
        pass
    bridge = getattr(tr, "_netmod_bridge", None)
    if bridge is not None and bridge.error:
        parts.append(f"TLS layer: {bridge.error}")
    mon = getattr(tr, "_netmod_monitor", None)
    if mon is not None and mon.reason:
        parts.append(mon.reason)
    return "; ".join(parts) or "connection closed by the remote side or the network (no error reported)"
