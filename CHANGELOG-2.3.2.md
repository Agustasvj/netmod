# NetMod 2.3.2 - connection stability

## What was wrong (found by reproducing it, not guessing)
1. **SSH re-key stall.** paramiko forces a re-key after 512 MiB. Under parallel traffic the key
   exchange can stall and paramiko kills the whole session ("Key-exchange timed out waiting for key
   negotiation"). Raised to 64 GiB (OpenSSH's own default for AES). `netmod/netcore.py:apply_transport_limits`
2. **Unsafe TLS socket sharing.** paramiko reads and writes the same `ssl.SSLSocket` from different
   threads; OpenSSL forbids that. With heavy concurrent writes the session died at random times
   (2 s / 11 s / 28 s in 3 of 3 trials) and never with the fix (0 of 3). One thread now owns the TLS
   socket (`TlsBridge`). Opt out with profile key `"use_tls_bridge": false`.
3. **Keepalives could not detect a dead link.** paramiko's keepalive never asks for a reply.
   `LivenessMonitor` sends a request the server must answer and drops/reconnects after 45 s of silence.
4. **Reconnect made drops worse.** The SOCKS listener was torn down on every drop, so apps got instant
   "connection refused". The listener now stays up and parks new connections up to 25 s while SSH
   reconnects (fast first retry, keeps trying for 10 minutes instead of 10 attempts).
5. **DNS opened one SSH channel per lookup** (bursts of dozens per page). Now pooled and reused.
6. **QUIC (UDP/443) was silently black-holed**, causing multi-second YouTube stalls before browsers
   fell back to TCP. The helper now rejects it with an nftables rule (removed on disconnect).
7. Half-closed relays leaked channels (now reaped after 30 s idle); listen backlog 5 -> 256;
   `PrefixedSocket` lacked `send()` (proxy-CONNECT path would crash).

## Diagnostics
Every drop is logged with its cause ("SSH session ended after 213s. Cause: ...") plus per-minute
session statistics on the Logs page. If drops persist, send that log.

## Upgrade
Re-run `./install.sh` (the privileged helper must be reinstalled for the QUIC rule) and
`./setup-deps.sh` (adds `nftables`). No log-out needed.

## Not verified
Tested on loopback against a paramiko test server, not against your provider or a real Pop!_OS
network stack. Run `~/.local/share/netmod/.venv/bin/python -m unittest discover -s tests -v`.
