# What is protected, and when

This describes what the code does. See [SECURITY.md](../SECURITY.md) for the threats and for reporting a problem.

"Refused" means routes (and on Windows also firewall filters) that reject the traffic. "Full tunnel" means the VPN takes all
traffic; a "split tunnel" takes only some networks, and everything else is always on the normal network.

## Traffic by state

| State | Traffic the VPN takes | DNS | IPv6, if the VPN has none | Linux test (`tests/integration.sh`) |
| :--- | :--- | :--- | :--- | :--- |
| Disconnected | Normal network | Normal | Normal | `basics` |
| Connecting | Normal network | Normal | Normal | `wireguard` (wrong key leaves traffic alone) |
| Connected, full tunnel | Into the VPN | The VPN's servers, if it supplies any | Refused | `basics`, `ipv6`, `wireguard` |
| Connected, split tunnel | Its networks into the VPN | Depends on the VPN's settings | Untouched | `basics`, `ipv6` |
| Reconnecting | Held: not sent any other way | Still set to the VPN's | Full tunnel: still refused. Split tunnel: untouched | `network` |
| Paused | Normal network | Normal | Normal | `pause`, `ipv6`, `wireguard` |
| Disconnecting | As before, until the engine has ended | As before | As before | only the result is checked |
| Blocked | Refused | See below | Full tunnel: refused. Split tunnel: untouched | `network`, `crash`, `attacks` |
| "Connect again" from Blocked | **Normal network until the new tunnel is up** | Normal | Normal | not tested |
| Service killed while Blocked | Still refused, until the service is back and restores the normal network | See below | As while Blocked | `crash` |
| Service killed while Connected or Reconnecting: OpenVPN, or WireGuard in user space | Refused until the service is back, which then restores the normal network | See below | As while Connected | only that the engine ends and a restart restores (`crash`, `wireguard`), **not the refusal** |
| Service killed while Connected or Reconnecting: WireGuard in the kernel | **Still into the VPN**: the interface and routes stay until the service is back | Still set to the VPN's | As while Connected | only that a restart restores (`wireguard`) |
| Service killed while Disconnected, Connecting or Paused | Normal network | Normal | Normal | only that a restart after Paused restores (`crash`) |
| After a reboot | Normal network; nothing connects by itself | Restored from the journal if needed | Normal | not tested |

Only Linux has end-to-end tests of these states. On Windows, `crates/core-net/tests/windows_live.rs` (run by CI, except the
full-tunnel test) checks routes, firewall filters, DNS rules and recovery on a real Windows, but no test runs a VPN session
there.

Details that matter:

- **Blocked** happens only if the session had connected, was not paused, and was routing traffic. A session that fails
  before that, or ends while paused, ends Disconnected.
- **Connecting again** from Blocked first undoes everything, then starts the new session. An attempt that fails leaves the
  network open.
- **DNS while Blocked, or after the service was killed.** Windows keeps its DNS rules, so lookups fail. Linux with a plain
  `resolv.conf` keeps the VPN's servers, so lookups fail. With systemd-resolved the settings belong to the tunnel interface
  and go away with it, so a DNS server on your local network may be asked again. This last case is not tested.

## What stays outside the tunnel on purpose

- The **VPN server's address**: any program can reach that address directly.
- **Directly connected networks**, such as your printer. On Linux, any network whose route is more specific than the VPN's.
  On Windows, only private and link-local ranges.
- Networks that the server or profile **excludes**. The app shows them under "Outside the VPN".
- Loopback, and on Windows also DHCP and IPv6 neighbor discovery.

## Differences between the platforms

- **Linux** uses routes only, with no firewall rules: every tunnel route has a second, `unreachable` one behind it. Rules
  that send traffic to another routing table (other VPN software, some container setups) are not overridden.
- **Windows** adds Windows Filtering Platform filters, because a program bound to one adapter's address ignores other
  adapters' routes. The filters outlive the service and are gone after a restart of Windows. Traffic forwarded for virtual
  machines is covered by the routes only.

## Known limits

- A local network can push routes that are more specific than the VPN's (TunnelVision); `vpnctl leak-check` does not look
  for this.
- A full tunnel without DNS servers from the VPN leaves your usual DNS servers in use; one on your local network is then
  asked directly.
- Members of the `vpnsuite` group choose where the computer's traffic goes, and can disconnect.
- With kernel WireGuard, packets are handled in the kernel.

## Attack review

An independent review on 2026-12-31 attacked the code with proofs of concept and fuzzing. As summarised in
[PLAN.md](PLAN.md#security-checks), it found no way to root, no access to root's files and no memory error, but 11 problems,
all fixed. The fixes, as recorded in the repository's history:

- A session that ended by itself, for example through a wrong certificate from someone on the way to the server, left
  traffic unprotected. Every tunnel route now has a refusing one behind it, and the state is Blocked.
- A profile could copy private files into itself. Only PEM blocks from ordinary files next to it are included.
- Logs from a hostile server could become unreadable or use much memory. They are paged and limited.
- Profiles are limited in size, and the list of them is kept in memory.
- Pushed routes are applied in one batch and limited to 1,000.
- Text from servers and profiles is stripped of control characters.
- A server could forge the reported cipher. It is read only from the engine's own log lines.
- Excluded networks are shown, and servers no longer in use lose their exception from the tunnel.
- Connections to the service are limited per user, and idle ones are closed.
- Stopping during start-up took 5 seconds.

The group `attacks` in `tests/integration.sh` repeats several of these attacks. The full report is not in the repository.
