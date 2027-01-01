# Security

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion.** Report privately on GitHub: the repository's **Security** tab
→ **Report a vulnerability**. If that button is not there, write to the maintainer through the address on their GitHub
profile, without details, and ask for a private way to send them.

Say which version and system, what an attacker needs and can do, and how to reproduce it. Do not send real profiles, keys
or passwords: make test ones. Please test only on computers and VPN servers that are yours.

## Supported versions

| Version | Security fixes |
| :--- | :--- |
| The newest release | Yes |
| The newest nightly build | Yes, in the next nightly build |
| Anything older | No: update first |

There is no stable release yet. Nothing updates itself: watch the repository's releases and advisories.

## Response targets

One person maintains this project in their own time. These are the targets, not a guarantee.

| Step | Target, from the report |
| :--- | :--- |
| Answer that it arrived | 7 days |
| First assessment: confirmed or not, and how severe | 14 days |
| Fix for critical or high: code from elsewhere runs as root or administrator, or protected traffic or a secret gets out | 30 days |
| Fix for medium: the same, but it takes an unusual setup or access that the attacker should not easily have | 90 days |
| Fix for low: hardening and everything else | The next release |

If a target will be missed, the reporter is told. Please keep the report private until the fix is published, or for
90 days, and agree with us on another date if one is needed.

## How an advisory is handled

1. The report is kept in a draft GitHub security advisory, which only the maintainer and invited people can read.
2. The fix is prepared privately, with a test, in the advisory's temporary private fork or locally. GitHub runs no
   workflows there, so `scripts/ci.sh` is run by hand.
3. The fix is merged and released, noted under **Security** in `CHANGELOG.md`, without details that help an attack before
   people could update.
4. The advisory is published with the affected and fixed versions, the severity, ways around it and, if the reporter
   wants, their name. For a released version, a CVE identifier is requested through GitHub.

## What is protected, and how

| Attacker | Defence |
| :--- | :--- |
| Malicious VPN server | The OpenVPN engine and user-space WireGuard give up their privileges before they read input (the Windows portable version, which is not published, is the exception: see below). Addresses, routes and domains from the server are parsed strictly by the daemon |
| Malicious profile | Profiles are parsed and rebuilt from an allowlist. Commands in them (`up`, `PostUp`, plugins) are never run |
| Other users of the computer | Only root and members of the `vpnsuite` group can reach the daemon. Its files are readable by root only |
| Someone on the network | A lost connection holds traffic instead of leaking it. IPv6 is blocked if the VPN cannot carry it. A packet filter holds what routes cannot |

Members of the `vpnsuite` group are trusted to choose which VPN the computer uses, and so where its traffic goes. They are
not trusted with root.

## While connected or blocked

Routes send traffic into the tunnel, or refuse it. A packet filter (Linux: the nftables table `inet vpnsuite`; Windows:
filters of this program's provider) repeats that for traffic that does not follow the routes: routes a network hands out
(TunnelVision) and programs bound to a network card.

- The way to the VPN server is open to the VPN's own programs only, on the profile's ports: by user id or socket mark on
  Linux, by program path on Windows. With an HTTP proxy it is the way to the proxy, on the proxy's port. **Except WireGuard on Windows:** its driver sends from the kernel, so there is no
  program to name, and any program can reach that address on that UDP port, outside the tunnel.
- In a full tunnel, name lookups (ports 53 and 853) pass only through the tunnel, also to a resolver in the local network.
  Multicast DNS and LLMNR (ports 5353 and 5355) are refused outside it too, also where the local network is reachable:
  they would tell it the names you look up. So printers and other devices that are found that way are not found while a
  full tunnel is connected or traffic is held; reach them by address. Other ways of asking the local network for a
  name, such as NetBIOS or SSDP, are not refused. A split tunnel leaves lookups alone.
- On Linux, what stays in this computer is let through: private addresses on the way to containers and virtual machines
  (veth and dummy interfaces, bridges with only those or tap devices on them, vxlan, geneve and ipip overlays), name
  lookups included. An interface with a gateway or a public route on it (for an overlay: a public route) is not one of them.
- On Linux, private networks that another tunnel (a tun or WireGuard interface) leads to stay reachable through it, so
  that another VPN, and remote administration over it, keeps working. 100.64.0.0/10 counts as private here. Name lookups
  to them are refused in a full tunnel. The other VPN's own connection to its servers is held like any other traffic, so it
  goes through this tunnel or is refused. This is tested with a stand-in interface, not with Tailscale or another VPN.
- "Local network" means private and link-local ranges only. A public range that the network declares to be local goes
  through the tunnel. DHCP and neighbor discovery stay open. Where it is refused, the filter refuses every such network;
  only the first 32 also get refusing routes of their own.
- To find a server's address while the tunnel is down, the daemon reads the hosts file, then asks the name servers that
  were in use before the VPN, completing a single word with the search domains of that time. For WireGuard, the system is
  asked as a last resort; what it sends is held by the same filter. The answer is not authenticated, as with any first
  connection; it only decides which address the VPN programs may contact, and the VPN protocol authenticates the server.
  On Linux the name servers of the network of the moment are asked first, and where none answers, the addresses that
  the name was last connected at are used; see [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md).
- `vpnctl leak-check` and `vpnctl status` report routes that lead past the tunnel and public ranges declared as local.

A server can push more than can be applied. At a first connection, that connection fails and the network stays as it was.
Where traffic has to be held instead, as when a timed pause ends, all traffic off the local network is refused, also in a
split tunnel.

On Linux, only Pause and Disconnect open direct access again. The service keeps on disk that traffic is to be
protected: when it is stopped, restarted, killed or the computer is rebooted while the VPN protects traffic (connected,
reconnecting, blocked, switching or in a timed pause), the routes and the filter stay, or are put back when the service
starts, and the state is **Blocked**. Connect again, or disconnect. Nothing is blocked after a Disconnect or during a
pause without a time, and nothing before the service has started: **a computer that boots is on the normal network until
then**. A package upgrade does not restart a service that is protecting traffic; the new version starts after the next
`systemctl restart vpnsuite` or reboot.

To get out: `vpnctl disconnect`, or **Use the normal connection** in the app. If the service is stopped or cannot start
and the network stays blocked, as root:

```bash
/usr/libexec/vpnsuite/vpn-daemon --recover   # routes, DNS and filter, from the journal
```

It also works if the journal is damaged or was written by a newer version, as after a downgrade: it then uses the copy in
`journal.json.bak` and removes the packet filter and every route of the program. The original DNS settings are only known
from the journal or its copy; if both are lost, it says so and you restart the network manager or edit
`/etc/resolv.conf`. The service, when it starts with such a journal, holds traffic if what is left of it, or of the
program's routes, says that it was protected.

If the program is gone too, this opens the network, but leaves DNS as the VPN set it (the original is in
`/var/lib/vpnsuite/journal.json`):

```bash
nft delete table inet vpnsuite
ip route flush proto 157
ip -6 route flush proto 157
```

Removing the package restores the network. On Windows the protection does not outlast the service: stopping or
restarting it, or restarting the computer, puts the normal network back and removes the filters.

## Known limits

- While paused, traffic is not protected, which is the purpose of pausing.
- Nothing is blocked while the computer starts, until the service runs. A service that is disabled blocks nothing after a
  reboot.
- A network that uses private addresses is trusted as local: whoever runs it sees what you send to those addresses. That
  includes a private range that it routes to make you believe a public service is local (by DNS, for example).
- Anybody who can run a program as root, or as the VPN's own user, can pass the filter.
- A resolver that runs on this computer and forwards over the network is refused in a full tunnel unless it uses the tunnel.
- Traffic that containers and virtual machines send out through this computer is held by the same filter on Linux. That,
  and what stays on the computer, is tested with a stand-in for a container network (network namespaces), not with a
  container runtime or a virtual machine.
- A bridge that holds a network card is a way out, also if containers share it; lookups that they send through this
  computer to the network there are refused in a full tunnel.
- What a Linux bridge only switches from one of its ports to another is not filtered: a virtual machine or container
  bridged onto the local network is a machine of its own there, and the VPN does not protect it. The same holds for what
  this computer routes back out of the bridge that it came in on.
- With kernel WireGuard, packets are handled in the kernel.
- On Windows, the CI's tests on a real Windows cover the filters that follow the routes, and run OpenVPN and WireGuard
  sessions with test servers: split tunnels over IPv4, once with the local network blocked. That run needs the rule for the
  server's address, but nothing checks it by itself. The rules for name lookups, and the lookup past the tunnel, have unit
  tests only: they have never run on Windows. No full tunnel and no IPv6 has been run against a server there.
- On Windows, traffic forwarded for virtual machines is held by the routes only, so a more specific route can take it
  past the tunnel.

In the installed Windows version the engine runs with almost no rights. The portable version, which earlier nightly builds
contained and which is no longer published, leaves it and the app administrator rights: replace such a copy with the
installer.

What each state lets through, per platform: [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md). What the program stores and
sends: [PRIVACY.md](PRIVACY.md).
