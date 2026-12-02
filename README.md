# NetMod 2.3 – System-Wide SSH Tunnel Manager for Pop!_OS

NetMod is a native desktop application for **Pop!_OS 24.04 (Ubuntu Noble)** built with Python and PySide6. It manages SSH tunnels, TLS-wrapped SSH connections, system-wide routing via `tun2socks`, and desktop/CLI proxy integration (GNOME, APT, pip).

---

## What's New in NetMod 2.3.2
See `CHANGELOG-2.3.2.md` (connection-stability release).

## What's New in NetMod 2.3

1. **Automatic SSH recovery** – detects established SSH transport loss, retries with bounded exponential backoff, and recreates the local SOCKS listener while retaining the existing TUN routes during recovery.
2. **SSH host-key pinning** – profiles can store an independently verified `SHA256:` host-key fingerprint. An empty pin is allowed for compatibility but is clearly warned about in logs.
3. **TLS 1.2 minimum with TLS 1.3 support** – the client no longer caps TLS at 1.2; it negotiates TLS 1.3 when supported.
4. **Restricted privileged control socket** – `/run/netmod/netmod.sock` is now group-owned by `netmod` and mode `0660`; the daemon rejects peers outside that group. The installer adds the invoking desktop user to the group; log out and back in after updating.

## What's New in NetMod 2.2

1. **Decoupled TLS SNI & Certificate Hostname Verification**
   - Resolves the critical `[SSL: CERTIFICATE_VERIFY_FAILED] Hostname mismatch` error.
   - Allows user-configured SNI (a hostname explicitly authorised by your server operator) sent in the TLS ClientHello while independently validating the server's certificate against the actual destination host (`uk3.taskflowhub.org`).
   - SNI is completely configurable and never hard-coded.

2. **Dedicated 8-Stage Non-Destructive Test Connection Feature**
   - Sequentially verifies each layer of the connection without modifying system routes, DNS, firewall, or proxies:
     1. **Profile Validation** (hostname, port, credentials)
     2. **DNS Resolution** (verifies endpoint resolution and latency)
     3. **TCP Connection** (tests port reachability)
     4. **TLS Handshake** (negotiates TLSv1.3/TLSv1.2, reports cipher suite)
     5. **TLS Certificate Trust** (verifies chain against trusted system root CAs)
     6. **TLS Hostname Verification** (validates certificate identity)
     7. **SSH Protocol Handshake & Authentication** (verifies server key and user password)
     8. **Forwarding Capability Test** (verifies `direct-tcpip` dynamic forwarding channel)
   - Displays a detailed visual dialog with individual PASS/FAIL badges and diagnostic advice.

3. **Zero Repeated Administrator Authentication Prompts**
   - Eliminates Polkit popup loops on Connect, Disconnect, App Close, and APT/pip toggles.
   - Installs a restricted helper (`/usr/local/libexec/netmod-tun-helper`), Polkit rules (`/etc/polkit-1/rules.d/50-netmod.rules`), a sudoers rule (`/etc/sudoers.d/netmod`), and a systemd daemon (`netmod-service.service`).
   - Administrator authentication is required only once during installation.

4. **Commercial SSH Provider Tunnel Architecture (`tun2socks`)**
   - Commercial SSH providers (ListVPN, FastSSH, SSHOcean, Dropbear) support SSH dynamic port forwarding, but do not permit root `ssh -w` point-to-point TUN devices.
   - NetMod 2.2 establishes an authenticated SSH session, starts a local high-performance SOCKS5 proxy, and uses bundled `tun2socks` to route full system IPv4 traffic through `netmod0`.
   - Uses split default routes (`0.0.0.0/1` and `128.0.0.0/1`) to route all traffic without replacing or breaking the physical default gateway.
   - Pinned host routes prevent routing loops.
   - Configures leak-safe DNS routing via systemd-resolved (`resolvectl`).
   - Automatically blocks IPv6 traffic outside the tunnel to eliminate IPv6 leaks.

5. **Single-Instance Launcher**
   - Clicking the application launcher or executing `run.sh` while NetMod is running reuses the existing instance, unhiding or restoring the window to the foreground instead of spawning duplicate processes.

6. **Secure Credential Storage & UI Enhancements**
   - Passwords stored in the system desktop keyring (Secret Service / GNOME Keyring) — never saved in plaintext configuration files.
   - Password show/hide toggle (`👁 Show` / `🙈 Hide`).
   - Dark theme matching Pop!_OS desktop aesthetic.

---

## Commercial SSH Provider Profile Setup

To connect to commercial SSH providers like **ListVPN**:

- **Profile Name:** `ListVPN UK3`
- **SSH Host:** `uk3.taskflowhub.org`
- **SSH Port:** `443`
- **SSH Username:** `listvpn.net-mbuvi1`
- **SSH Password:** *(Your provider account password)*
- **TLS-wrap SSH server connection:** `Checked`
- **TLS SNI:** *(Enter an SNI hostname authorised by your server operator, or leave blank to use the SSH host)*
- **SSH host-key pin:** *(Enter the provider-verified `SHA256:...` fingerprint; recommended)*
- **Verify TLS certificate:** `Checked`
- **Verify certificate against:** `Destination SSH Host (Recommended)`
- **Connection Mode:** `System-wide TUN (SSH SOCKS + tun2socks)`

Click **Test Connection** to verify DNS, TCP, TLS, certificate trust, SSH authentication, and dynamic forwarding before connecting. The test also reports the SSH server's SHA256 fingerprint. Verify it with your provider and save it in **SSH host-key pin** before relying on the connection.

---

## Installation & Setup

### 1. Install Dependencies
Run the dependency installer to prepare system packages and the Python virtual environment:
```bash
./setup-deps.sh
```

### 2. Install NetMod
Run the installer to copy files, install the desktop entry, and configure the privileged helper:
```bash
./install.sh
```
*(You will be prompted for administrator authentication to install the helper and systemd service. The installer adds the invoking desktop user to the `netmod` group; log out and back in before using the restricted control socket.)*

### 3. Launch NetMod
- From your application launcher: search for **NetMod**.
- From the terminal:
  ```bash
  ~/.local/share/netmod/run.sh
  ```

---

## Uninstallation

To cleanly remove NetMod, its privileged helper, systemd services, and desktop entry:
```bash
./uninstall.sh
```

---

## Architecture Overview

```
                      +-----------------------------+
                      |   NetMod Desktop GUI        |
                      |   (Unprivileged user)       |
                      +--------------+--------------+
                                     |
                       [Local SOCKS5 on 127.0.0.1:10808]
                                     |
                      +--------------v--------------+
                      |   Paramiko SSH Client       |
                      |   (Over TLS stream / SNI)   |
                      +--------------+--------------+
                                     |
                                     | TLS (Port 443)
                                     v
                      +-----------------------------+
                      |   Commercial SSH Provider   |
                      |   (uk3.taskflowhub.org)     |
                      +-----------------------------+
                                     ^
                                     |
                     [System Traffic: netmod0]
                                     |
+------------------------------------+------------------------------------+
|  Kernel IP Routing:                                                     |
|  - Pinned route: 51.38.71.51/32 via physical gateway                   |
|  - Split routes: 0.0.0.0/1 & 128.0.0.0/1 via netmod0                    |
|  - DNS: resolvectl dns netmod0 1.1.1.1                                  |
|  - IPv6: unreachable default metric 1 (leak prevention)                |
|  - tun2socks daemon: captures netmod0 -> 127.0.0.1:10808                |
+-------------------------------------------------------------------------+
```

---

## Troubleshooting

- **Certificate Mismatch:** Ensure "Verify certificate against" is set to *Destination SSH Host* if using an SNI fronting/bug-host that differs from the server's certificate.
- **SSH Authentication Failed:** Ensure your account password has not expired on the provider's website.
- **Port 443 Timeout:** Check whether your local ISP filters traffic; if so, specify an authorized SNI in the TLS configuration.
- **Helper Logs:** Inspect `/run/netmod/` or `~/.config/netmod/netmod.log` for runtime diagnostic logs.


## NetMod 2.3 security and recovery notes

- Automatic reconnection is for unexpected SSH transport loss. It keeps the already-installed TUN route in place while attempting up to seven reconnects with increasing delays; if all attempts fail, NetMod restores the original network configuration.
- This is not a formal kill-switch guarantee. Test routing and DNS behaviour on the target machine before relying on it for sensitive traffic.
- A blank SSH host-key pin is backward-compatible but does not protect against an active SSH man-in-the-middle attack. Obtain the fingerprint through an independent trusted channel and save the `SHA256:...` value in the profile.
- TLS certificate verification should remain enabled. TLS SNI must be a hostname the server operator authorises; do not impersonate unrelated services or use configurations intended to evade network billing or access controls.
- After upgrading the privileged helper, log out of Pop!_OS and back in so the new `netmod` supplementary group membership is active.
- The privileged socket is group-restricted. Users who need to operate NetMod must be members of the `netmod` group.
