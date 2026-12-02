# Upgrade an existing NetMod 2.2 installation to 2.3

This is an in-place source upgrade. It preserves `~/.config/netmod/config.json` and credentials stored in the desktop keyring.

1. Disconnect NetMod and quit the application completely.
2. Extract `netmod-2.3-hardened.zip`.
3. Open the extracted `netmod-popos` directory in Terminal.
4. Run:

   ```bash
   chmod +x install.sh
   ./install.sh
   ```

5. When the privileged installer finishes, **log out of Pop!_OS and log back in**. This activates membership in the new `netmod` group, which is required to access the restricted root helper socket.
6. Launch NetMod from the Applications menu.

Run that test command from the extracted `netmod-popos` source directory. The installer does not copy the test suite into the installed application directory.

The Python dependencies are unchanged from 2.2. If the existing virtual environment was removed, run `./setup-deps.sh` before launching.

## SSH host-key pinning

Open the server profile and find **SSH host-key pin**. The first connection with an empty field logs an observed `SHA256:...` fingerprint but does not authenticate the server identity against a saved pin. Obtain the correct fingerprint from your SSH provider through an independent trusted channel, enter it in the field, and save the profile. A mismatch blocks the connection.

## Important

- Do not run the old and new privileged helper simultaneously; quit NetMod before upgrading.
- The upgrade changes the privileged socket from world-accessible to `root:netmod` mode `0660`.
- Automatic reconnect is enabled for unexpected SSH transport loss. It leaves the TUN routes installed during retries. If retries are exhausted, NetMod performs normal cleanup.
- This is not a certified kill switch. Validate the actual network behaviour before relying on it for sensitive activity.
- Keep TLS certificate verification enabled and use only SNI values authorised by your server operator.
