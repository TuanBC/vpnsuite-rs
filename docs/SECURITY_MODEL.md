# What is protected, and when

This describes what the code does. See [SECURITY.md](../SECURITY.md) for the threats and for reporting a problem.

"Refused" means that routes and a packet filter reject the traffic. The routes say where traffic goes. The filter (Linux:
the nftables table `inet vpnsuite`; Windows: filters of this program's provider) holds what does not follow them. "Full
tunnel" means the VPN takes all traffic; a "split tunnel" takes only some networks, and everything else is always on the
normal network.

## Traffic by state

| State | Traffic the VPN takes | DNS | IPv6, if the VPN has none | Linux test (`tests/integration.sh`) |
| :--- | :--- | :--- | :--- | :--- |
| Disconnected | Normal network | Normal | Normal | `basics` |
| Connecting, from Disconnected | Normal network until the tunnel is up | Normal | Normal | `wireguard` (wrong key leaves traffic alone) |
| Connected, full tunnel | Into the VPN | The VPN's servers, if it supplies any; lookups past the tunnel are refused | Refused | `basics`, `filter`, `ipv6`, `wireguard` |
| Connected, split tunnel | Its networks into the VPN | Depends on the VPN's settings; none are refused | Untouched | `basics`, `filter`, `ipv6`, `routing` |
| Reconnecting | Held: not sent any other way | Still set to the VPN's | Full tunnel: still refused. Split tunnel: untouched | `network`, `wireguard` |
| Paused | Normal network | Normal | Normal | `pause`, `filter`, `ipv6`, `wireguard` |
| Disconnecting | As before, until the engine has ended | As before | As before | only the result is checked |
| Blocked | Refused | See below | Full tunnel: refused. Split tunnel: untouched | `network`, `crash`, `blocked`, `filter`, `attacks` |
| Switching to another profile, from connected or paused | **Held** from the command on, until the new tunnel is up; Blocked if it does not come up | As while Blocked | As while Blocked | `blocked` |
| Connecting again from Blocked | **Still refused** until the new tunnel is up | As while Blocked; the service itself looks up the server, see below | As while Blocked | `blocked`, `wireguard` |
| Service stopped or restarted while traffic was protected (Linux) | Refused; **Blocked** once it is back | As while Blocked | As while Blocked | `crash`, `filter`, `leaks` |
| Service killed while Blocked, Connected or Reconnecting: OpenVPN, or WireGuard in user space | Refused; **Blocked** once it is back | As while Blocked; systemd-resolved drops the VPN's servers with the tunnel | As while Blocked | `crash`, `filter`, `leaks` (OpenVPN); **not tested** for WireGuard in user space |
| Service killed while Connected or Reconnecting: WireGuard in the kernel | **Still into the VPN** until the service is back; then Blocked | Still set to the VPN's | As while Connected | `wireguard`, `leaks` |
| Service stopped or killed while Disconnected, in a pause without a time, or connecting for the first time | Normal network | Normal | Normal | `crash`, `leaks` |
| Service stopped or killed during a timed pause | Normal network until the service is back, then Blocked (a stop blocks at once) | Normal, until Blocked | As while Blocked | unit tests |
| Service stopped while traffic was protected (Windows) | **Normal network** | Restored | Normal | unit tests |
| After a reboot, until the service runs | **Normal network** | Normal | Normal | `leaks` |
| After a reboot, traffic was protected before it (Linux) | Refused; **Blocked** | As while Blocked | As while Blocked | `leaks`, by taking away what a reboot would; no real reboot |

The group `leaks` captures every packet that leaves the client, on both of its uplinks, through these changes of state, and
fails on one that the step does not allow. Where traffic is held, the allow list is the VPN server's address and port, what
the link itself needs (ARP, DHCP, IPv6 neighbor discovery) and, unless the profile blocks it, the local network, though
no name lookups there, by multicast DNS and LLMNR neither. Its part with systemd-resolved needs that program. It also
plants leaks of its own and fails if it does not catch them. It records these as known to be open today, and fails when one of them no longer
is: connecting for the first time and between the attempts of it, and after a reboot before the service runs.

The service manager starts a killed service again within seconds (on Linux systemd does, on Windows the service's recovery
settings ask for it). On Linux it then blocks what was protected; on Windows it restores the normal network.

Only Linux has end-to-end tests of all these states, with OpenVPN and WireGuard servers in network namespaces. On Windows,
`crates/core-net/tests/windows_live.rs` (run by CI, except the full-tunnel test) checks routes, the filters that follow them,
DNS rules and recovery on a real Windows, and `tests/windows-e2e.ps1` connects and disconnects the installed version with
OpenVPN and WireGuard test servers: split tunnels over IPv4, once with the local network blocked. Its lifecycle steps
(`OpenVpnLifecycle`, `WireGuardLifecycle`) also check pause and resume, with and without a time, a lost server and a
killed service there, and Blocked for OpenVPN after its engine dies. Full tunnels and IPv6 have no end-to-end test there.
The filter rule for the server's address is only needed by those runs, not checked by itself; those for name lookups have
unit tests only and have never run on Windows.

Details that matter:

- **What the service keeps on disk** (`journal.json`, root only) besides its changes: that traffic is to be protected,
  the profile, whether the local network was open, what is refused, and the name servers and search domains from before
  the VPN, and the addresses that servers with a name were last connected at. Disconnect, a pause without a time and `vpn-daemon --recover` clear it. Removing the package does too.
- **Blocked** happens when a session that had protected traffic ends without the user asking. So does a session that ends
  during a timed pause, a pause that cannot resume, and a new attempt from Blocked that fails. A first connection that fails
  before it is up, and a session that ends during an open-ended pause, end Disconnected. A connection that is to be
  retried uses the normal network between its attempts, unless traffic was held before it.
- **What a helper reports** about a tunnel is not trusted: one for another interface than the service's own, or with more
  routes, addresses or DNS entries than are supported, changes no interface, route or DNS setting (unit tests with a
  session that lies).
- **Connecting again** from Blocked keeps the traffic refused. Only the VPN's own programs may reach the new server.
  Because lookups lead nowhere, the service reads the hosts file and then asks the name servers that were in use before the
  VPN, past the tunnel, without encryption. An answer only decides which address the VPN programs may contact.
  On Linux it asks the name servers of the network that the computer is on now first (from systemd-resolved, from
  `resolv.conf`, or from NetworkManager), so that a move to another network does not strand held traffic; whoever runs
  that network sees the server's name. If the VPN's own settings are still in `resolv.conf` and neither of the others
  knows better, only the earlier name servers are left. Where nobody answers, the addresses that the name was last
  connected at are used. Those are only recorded for a profile whose servers all have one name. Tested by moving between
  two uplinks in `leaks`; NetworkManager's list is only checked by a unit test.
- **Settings that another program takes away** are set again on Linux: a rewritten `resolv.conf`, and with
  systemd-resolved the tunnel's name servers and domains, as after `resolvectl revert` or a restart of it. A change
  of the name servers is seen at once, one of the domains alone at the next look, within about two seconds. Until then
  the filter of a full tunnel refuses lookups that would go elsewhere.
- **DNS while Blocked, or after the service was killed.** In a full tunnel the filter refuses lookups that would leave the
  computer, so they fail. In a split tunnel lookups are left alone: whether they work depends on whether the servers still
  configured can be reached. With systemd-resolved the VPN's settings belong to the tunnel interface and go away with it, so
  your usual DNS servers are asked again. The split-tunnel case is not tested.
- **Sleep and wake.** Routes and the packet filter stay while the computer sleeps. On waking (logind's
  `PrepareForSleep`, Windows power notifications) a connected session contacts the server again with them in place; during
  a pause that waits for its end. Tested with unit tests and a private message bus, not by suspending a computer; `leaks`
  stops the programs and the links for a while in its place.
- **Upgrading the Linux package** does not restart a service that is protecting traffic, also one of a version without
  the packet filter, which is told by its status (`blocked` in `tests/integration.sh`, and `tests/package.sh` in a virtual
  machine).

## Importing from a link

A link is downloaded by the app or `vpnctl`, with the user's own rights; the service has no code that fetches anything.
Only `https` is used, with certificate verification that cannot be turned off, also after redirects; size and time are
limited. The result goes to the service as the text of a file does and is checked the same way, and no file that it names
is read. The user sees the sender and the VPN servers before it is saved. A valid certificate only says which host sent
the file, not that the host or the profile is honest. The download takes the way the computer's traffic takes at that
moment: through the VPN if one is connected, and not at all while traffic is blocked. Tested against a server in the test
process (`crates/fetch`), not against a public one.

## What stays outside the tunnel on purpose

- The **VPN server's address**, for the VPN's own programs and the profile's ports only. On Linux they are told apart by
  user id or socket mark, on Windows by program path. **WireGuard on Windows is the exception:** its driver sends from the
  kernel, so any program can reach that address on that UDP port.
- **Directly connected private and link-local networks**, such as your printer. A public range that the network declares
  to be local goes through a full tunnel. In a full tunnel, name lookups to local addresses are refused. A profile can be
  set to refuse the local network; see below. The VPN's name servers, and a VPN subnet that is the same as a local
  network, go through the tunnel all the same.
- Networks that the server or profile **excludes**. The app shows them under "Outside the VPN".
- Networks that **you** list as outside the VPN in a profile's settings, and with "only these inside", everything that is
  not listed; see below.
- On Linux, private addresses of **containers and virtual machines** on this computer, and private networks that **another
  tunnel** (a tun or WireGuard interface, such as another VPN) leads to. Name lookups to the latter are refused in a full
  tunnel. [SECURITY.md](../SECURITY.md#while-connected-or-blocked) says exactly which interfaces count.
- On Linux, what a **bridge** only switches between its ports, such as the traffic of a virtual machine bridged onto the
  local network.
- Loopback, DHCP, IPv6 neighbor discovery, and on Linux local multicast and broadcast. On Windows a full tunnel refuses
  multicast and broadcast to the local network, so discovering and casting to devices does not work there.

## Your own lists of networks

A profile's settings can keep networks outside the tunnel, or send only listed ones into it. Both use what the server's
routes use: routes with refusing ones behind them, and the packet filter.

- **Outside:** a route past the tunnel and an exception in the filter, for that interface only. The server's routes for
  parts of a listed network are dropped. It stays open while connected, reconnecting and blocked. It does not open a
  local network that is to be refused, and the VPN's name servers stay in the tunnel.
- **Only inside:** the server's routes, full tunnel and exclusions are ignored. The listed networks, the VPN's subnet and
  name servers are routed into the tunnel, with refusing routes behind them, so a session that ends blocks them. Nothing
  else is protected: there are no refusals of lookups past the tunnel, and no blocking of IPv6 outside the list.

Before the first connection is up, everything is direct, as without a list. Tested on Linux, IPv4 and IPv6, including a
change of network, a crashed engine and programs bound to the network card (`routing` in `tests/integration.sh` with
OpenVPN servers, `wireguard` with a WireGuard server). On Windows it is built only.

## Blocking the local network

A profile's settings can refuse the local network while it is connected, paused connections aside. The networks on the
computer's own links get refusing routes, in parts that beat the connected network's own route, and the packet filter
refuses them and link-local, multicast and broadcast addresses, also to programs bound to a network card. What still gets
there is DHCP and IPv6 neighbor discovery, and the VPN's own traffic if the server is on the local network. The router
keeps a route, so that what goes through it works, but the filter refuses traffic to the router itself.

- A network that the VPN routes into the tunnel uses the tunnel, also if the local network has the same addresses.
  Networks that the server or profile excludes do not open the local network again.
- Containers, virtual machines and other tunnels on this computer are not the local network. On Windows, virtual adapters
  (Hyper-V, WSL) are not told apart yet and are treated as local.
- The filter holds what this computer sends and forwards. Datagrams that other machines send to it still arrive.
- A DHCP client that renews with an ordinary socket from a server that is not the router cannot reach it, and falls back
  to broadcasting when the lease nears its end.
- In a split tunnel, a name server on the local network is refused too.

## Differences between the platforms

- **Linux:** every tunnel route has a second, `unreachable` one behind it, and the nftables table also refuses what other
  software routes elsewhere, for example by its own routing table, apart from the exceptions above. It also covers traffic
  forwarded for containers and virtual machines.
- **Windows:** Windows Filtering Platform filters stand next to the routes, because a program bound to one adapter's address
  ignores other adapters' routes. They outlive the service and are gone after a restart of Windows. Traffic forwarded for
  virtual machines is covered by the routes only.

## Known limits

- A computer that boots is on the normal network until the service runs, also if traffic was blocked before: this is not
  a kill switch from boot. On Windows, stopping or restarting the service also puts the normal network back.
- A stop during a system shutdown leaves traffic blocked for the rest of it, so what needs the network then cannot reach
  it.
- A network that uses private addresses is trusted as local: whoever runs it sees what you send to those addresses.
- Anybody who can run a program as root (on Windows: as an administrator), or as the VPN's own account, can get past the
  filter.
- In a full tunnel without DNS servers from the VPN, your usual DNS settings stay, but a server on your local network is
  refused, so names may not resolve. The app says so.
- Routes that a local network pushes to pull addresses out of the tunnel (TunnelVision) are refused by the filter and
  reported by `vpnctl status` and `vpnctl leak-check`. On Windows this has not been tried, and traffic forwarded for virtual
  machines is not held.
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
