"""Stress harness: TLS+SSH session under heavy parallel load (loopback, no provider needed).
Usage:  python3 tests/stress_transport.py <stock|patched> [seconds] [workers]
Env:    CBRIDGE=1 client uses TlsBridge | SBRIDGE=1 server uses TlsBridge | CREKEY/SREKEY=<bits>
Needs:  paramiko, openssl CLI
"""
import socket, ssl, threading, time, sys, os, struct, logging
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import paramiko, subprocess
if not os.path.exists('/tmp/nm_cert.pem'):
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout','/tmp/nm_key.pem','-out','/tmp/nm_cert.pem','-days','2','-subj','/CN=localhost'], check=True, capture_output=True)
from netmod.netcore import TlsBridge
from netmod.netcore import apply_transport_limits, describe_transport_death

MODE = sys.argv[1]
SREKEY = int(os.environ.get('SREKEY', '0')); CREKEY = int(os.environ.get('CREKEY', '0'))
DURATION = float(sys.argv[2]) if len(sys.argv) > 2 else 40
WORKERS = int(sys.argv[3]) if len(sys.argv) > 3 else 12

# ---------- target server: client sends (down,up) ; server sends `down` bytes and swallows `up`
def target_conn(c):
    try:
        hdr = b''
        while len(hdr) < 8:
            p = c.recv(8 - len(hdr)); 
            if not p: return
            hdr += p
        down, up = struct.unpack('!II', hdr)
        def rd():
            got = 0
            while got < up:
                p = c.recv(65536)
                if not p: break
                got += len(p)
        t = threading.Thread(target=rd); t.start()
        sent = 0; blob = b'x' * 65536
        while sent < down:
            n = min(len(blob), down - sent); c.sendall(blob[:n]); sent += n
        t.join(); c.shutdown(socket.SHUT_WR)
    except Exception: pass
    finally: c.close()

tsrv = socket.socket(); tsrv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
tsrv.bind(('127.0.0.1', 0)); tsrv.listen(128); TPORT = tsrv.getsockname()[1]
threading.Thread(target=lambda: [threading.Thread(target=target_conn, args=(tsrv.accept()[0],), daemon=True).start() for _ in iter(int, 1)], daemon=True).start()

# ---------- ssh server over TLS (server side ALWAYS uses the bridge so only the client differs)
hostkey = paramiko.RSAKey.generate(2048)
class Srv(paramiko.ServerInterface):
    def __init__(self): self.dest = {}
    def check_auth_password(self, u, p): return paramiko.AUTH_SUCCESSFUL
    def get_allowed_auths(self, u): return 'password'
    def check_channel_request(self, kind, chanid): return paramiko.OPEN_SUCCEEDED
    def check_channel_direct_tcpip_request(self, chanid, origin, dest):
        self.dest[chanid] = dest; return paramiko.OPEN_SUCCEEDED

def pump(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d: break
            b.sendall(d)
    except Exception: pass
    finally:
        try: b.shutdown_write() if hasattr(b, 'shutdown_write') else b.shutdown(socket.SHUT_WR)
        except Exception: pass

def serve_ssh(raw):
    try:
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); sctx.load_cert_chain('/tmp/nm_cert.pem', '/tmp/nm_key.pem')
        tls = sctx.wrap_socket(raw, server_side=True)
        t = paramiko.Transport(TlsBridge(tls,'srv').start() if os.environ.get('SBRIDGE')=='1' else tls); t.add_server_key(hostkey)
        
        if SREKEY: t.packetizer.REKEY_BYTES = t.packetizer.REKEY_PACKETS = 2**SREKEY
        srv = Srv(); t.start_server(server=srv)
        while t.is_active():
            ch = t.accept(1)
            if ch is None: continue
            d = srv.dest.get(ch.get_id())
            def go(ch=ch, d=d):
                try:
                    s = socket.create_connection(d, 5)
                    threading.Thread(target=pump, args=(ch, s), daemon=True).start()
                    pump(s, ch)
                except Exception: pass
            threading.Thread(target=go, daemon=True).start()
    except Exception as e:
        print('server err', repr(e))

lsrv = socket.socket(); lsrv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
lsrv.bind(('127.0.0.1', 0)); lsrv.listen(8); SPORT = lsrv.getsockname()[1]
threading.Thread(target=lambda: [threading.Thread(target=serve_ssh, args=(lsrv.accept()[0],), daemon=True).start() for _ in iter(int, 1)], daemon=True).start()

# ---------- client
raw = socket.create_connection(('127.0.0.1', SPORT), 10)
cctx = ssl.create_default_context(); cctx.check_hostname = False; cctx.verify_mode = ssl.CERT_NONE
tls = cctx.wrap_socket(raw, server_hostname='localhost')
CB = os.environ.get('CBRIDGE')=='1'
tr = paramiko.Transport(TlsBridge(tls,'cli').start() if CB else tls)
if MODE == 'patched': apply_transport_limits(tr)
else: tr.use_compression(False); tr.set_keepalive(15)
if CREKEY: tr.packetizer.REKEY_BYTES = tr.packetizer.REKEY_PACKETS = 2**CREKEY
tr.start_client(timeout=20); tr.auth_password('u', 'p')
print(f'[{MODE}] connected, TLS={tls.version()}')

stats = dict(ok=0, fail=0, bytes=0); lock = threading.Lock()
stop = time.time() + DURATION; died_at = [None]
import random
DOWN = [int(x) for x in os.environ.get('DOWN','20000,300000,1500000').split(',')]
UP = [int(x) for x in os.environ.get('UP','2000,60000').split(',')]
def worker():
    while time.time() < stop and tr.is_active():
        down = random.choice(DOWN); up = random.choice(UP)
        try:
            ch = tr.open_channel('direct-tcpip', ('127.0.0.1', TPORT), ('127.0.0.1', 0), timeout=10)
            ch.settimeout(15)
            ch.sendall(struct.pack('!II', down, up))
            ch.sendall(b'u' * up)
            got = 0
            while True:
                d = ch.recv(65536)
                if not d: break
                got += len(d)
            ch.close()
            with lock:
                if got == down: stats['ok'] += 1; stats['bytes'] += got
                else: stats['fail'] += 1
        except Exception as e:
            with lock: stats['fail'] += 1
t0 = time.time()
ths = [threading.Thread(target=worker, daemon=True) for _ in range(WORKERS)]
[t.start() for t in ths]
while time.time() < stop and tr.is_active(): time.sleep(0.5)
alive = tr.is_active()
elapsed = time.time() - t0
print(f'[{MODE}] transport alive at end: {alive} after {elapsed:.1f}s | transfers ok={stats["ok"]} fail={stats["fail"]} MB={stats["bytes"]/1e6:.0f}')
if not alive: print('[%s] death reason: %s' % (MODE, describe_transport_death(tr)))
os._exit(0)
