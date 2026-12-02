# NetMod 2.3.0 changes

## Reliability
- Added established-session SSH transport monitoring with bounded exponential-backoff reconnection.
- Recreates the local SOCKS listener on the same port while retaining the system TUN route during reconnect attempts.
- Cancels reconnect attempts cleanly when the user disconnects or exits.

## Security
- Added per-profile SHA256 SSH host-key pinning. Empty pins remain compatible but generate an explicit warning.
- Restricted the privileged helper socket to the `netmod` group (0660) and added server-side group membership checks.
- Updated the system installer to create the group and add the invoking desktop user.
- TLS now requires at least TLS 1.2 and permits TLS 1.3 negotiation.

## Important validation notes
- A first connection with no saved SSH host-key pin is not protected against SSH host-key substitution. Verify the fingerprint with the provider independently and save it in the profile.
- Reconnection and route recovery require live testing against the actual SSH provider and Pop!_OS network stack.
- No claim is made that a complete kill switch is formally guaranteed by this release.
