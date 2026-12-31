# Security

## Reporting a vulnerability

Please do not open a public issue. Contact the maintainer privately through the address on their GitHub profile, with the
version, what an attacker could do, and how to reproduce it. If the repository is public, use **Security → Report a
vulnerability** instead.

Only the latest version gets fixes.

## What is protected, and how

| Attacker | Defence |
| :--- | :--- |
| Malicious VPN server | The OpenVPN engine and user-space WireGuard give up their privileges before they read input (the Windows portable version is the exception, see below). Addresses, routes and domains from the server are parsed strictly by the daemon |
| Malicious profile | Profiles are parsed and rebuilt from an allowlist. Commands in them (`up`, `PostUp`, plugins) are never run |
| Other users of the computer | Only root and members of the `vpnsuite` group can reach the daemon. Its files are readable by root only |
| Someone on the network | A lost connection holds traffic instead of leaking it. IPv6 is blocked if the VPN cannot carry it |

Members of the `vpnsuite` group are trusted to choose which VPN the computer uses, and so where its traffic goes. They are
not trusted with root.

In the installed Windows version the engine runs with almost no rights. The portable version leaves it administrator rights:
use the installer where the VPN server is not fully trusted.

Known limits: a network can hand out routes that are more specific than the VPN's (known as TunnelVision) and so pull chosen
addresses out of the tunnel; `vpnctl leak-check` does not look for that yet. While paused, traffic is not protected, which is the purpose of pausing. With kernel WireGuard, packets are
handled in the kernel.
