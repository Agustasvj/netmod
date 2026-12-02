# NetMod 2.3 source audit notes

Reviewed source: NetMod 2.2 archive supplied in this conversation.

## Changes applied
- `netmod/app.py`: bounded SSH reconnect loop for established transport drops; recreates local SOCKS listener while retaining existing TUN routing; cancellation on manual disconnect; fixes delayed helper-exit handling; adds SHA256 SSH host-key pin UI and validation; permits TLS 1.3 while requiring TLS 1.2 minimum; removes an unimplemented native SSH `-w` option from the connection-mode selector.
- `netmod/tun_helper.py`: control socket now uses `root:netmod` ownership and mode `0660`; server-side peer group membership is checked.
- `system/install-system.sh`: creates the dedicated `netmod` group and adds the invoking desktop user.
- `system/netmod-service.service`: applies a restrictive umask.
- Tests: added host-key fingerprint/pin checks.
- Documentation: added upgrade and security notes.

## Validation performed in this build environment
- Python syntax compilation passed for `app.py`, `tun_helper.py`, and `tests/test_netmod.py`.
- `bash -n` passed for all project shell scripts.
- The Python unit-test suite could not be executed in this build environment because Paramiko is not installed here. Run it inside NetMod's virtual environment on Pop!_OS:

  ```bash
  # Run from the extracted netmod-popos source directory:
  ~/.local/share/netmod/.venv/bin/python -m unittest discover -s ./tests -v
  ```

## Remaining live tests required on the target PC
- SSH reconnect against the user's actual provider after intentionally interrupting Wi-Fi.
- Confirm tun2socks continues to use the same local SOCKS port after reconnect.
- Confirm the original routes and DNS settings restore after retries are exhausted or the user disconnects.
- Verify DNS and IPv6 leak behaviour on the actual network.
- Verify the SSH fingerprint with the provider independently and save the pin.

No claim is made that these live network tests have been completed in this build environment.
