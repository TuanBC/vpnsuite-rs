# Security

## Reporting a vulnerability

Please do not open a public issue. Contact the maintainer privately through the address on their GitHub profile, with the
version, what an attacker could do, and how to reproduce it. If the repository is public, use **Security → Report a
vulnerability** instead.

Only the latest version gets fixes.

## What is protected, and how

| Attacker | Defence |
| :--- | :--- |
| Malicious VPN server | The OpenVPN engine and user-space WireGuard run without any privileges, and drop them before they read input. Addresses, routes and domains from the server are parsed strictly by the daemon |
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
  Linux, by program path on Windows.
- In a full tunnel, name lookups (ports 53 and 853) pass only through the tunnel, also to a resolver in the local network.
  A split tunnel leaves lookups alone.
- "Local network" means private and link-local ranges only. A public range that the network declares to be local goes
  through the tunnel. DHCP and neighbor discovery stay open.
- To find a server's address while the tunnel is down, the daemon asks the name servers that were in use before the VPN.
  The answer is not authenticated, as with any first connection; it only decides which address the VPN programs may
  contact, and the VPN protocol authenticates the server. After a move to another network those name servers may not
  answer; disconnecting and connecting again helps.
- `vpnctl leak-check` and `vpnctl status` report routes that lead past the tunnel and public ranges declared as local.

Only Pause and Disconnect remove the protection, and a restart of the service after a crash. If the service is gone and
the network stays blocked, as root:

```bash
nft delete table inet vpnsuite
ip route flush proto 157
ip -6 route flush proto 157
```

Removing the package does the same. On Windows, restarting the service removes the filters, and so does restarting the
computer.

## Known limits

- While paused, traffic is not protected, which is the purpose of pausing.
- A network that uses private addresses is trusted as local: whoever runs it sees what you send to those addresses. That
  includes a private range that it routes to make you believe a public service is local (by DNS, for example).
- Anybody who can run a program as root, or as the VPN's own user, can pass the filter.
- A resolver that runs on this computer and forwards over the network is refused in a full tunnel unless it uses the tunnel.
- Traffic forwarded for containers and virtual machines is held by the same filter on Linux; this is not tested.
- With kernel WireGuard, packets are handled in the kernel.
- The Windows filters and the name lookup on Windows are built and their logic is tested, but they have not run on Windows.
