# vpnsuite-rs

A desktop VPN client with a **Pause** button. Pausing sends your traffic over the normal network while the VPN session stays
signed in, so resuming takes milliseconds and never asks for your password. Pause until you resume, or for a set time.

![Connection, telemetry, paused and log views](docs/images/views.png)

- **OpenVPN** servers, including older ones (AES-128-CBC), and **WireGuard**, in the kernel or in user space.
- One-time codes: asked for by the profile, or by the server during sign-in.
- Sign-in with a browser (SAML, OpenID Connect and the like), when the OpenVPN server sends the address of its page.
- PKCS#12 (`.p12`) certificates, in the profile or in a file next to it. The bundle stays encrypted as it is; leave the
  passphrase empty if it has none.
- Settings per profile (in the app or with `vpnctl options`): own DNS servers, MTU, UDP or TCP, one of several servers, TLS 1.3, and an
  HTTP proxy, with or without a user name and password (also from the profile's `http-proxy`).
- Per profile, networks to keep outside the VPN, or the only ones to send through it.
- Live speed graph, session details, log viewer, tray icon, light and dark theme.
- Full tunnels cover DNS, and block IPv6 when the VPN cannot carry it. `vpnctl leak-check` shows where traffic goes.
- A packet filter holds traffic that does not follow the routes. In a full tunnel, name servers in the local network are
  refused; if the VPN sends no name server, the app says so, and a `dhcp-option DNS` line in the profile adds one.
- On Linux, traffic that the VPN protected stays blocked when the service crashes, is restarted or stopped, and after a
  reboot once it runs, until you connect again or disconnect. [SECURITY.md](SECURITY.md) says how to get out without
  the service.

**Status:** Linux works. On Windows, the CI connects the installed version to OpenVPN and WireGuard test servers with split
tunnels over IPv4. A full tunnel, IPv6, a server across the internet, the portable version with a server and anybody's own
computer have not been tried there, and the packet filter rules for name lookups have never run on Windows. One-time codes
and PKCS#12 were checked by hand on Linux only, and have no end-to-end test. That containers and other VPNs stay reachable
was tested with stand-ins, not with the real ones.

**Help:** [user guide](docs/USER_GUIDE.md), [troubleshooting](docs/TROUBLESHOOTING.md), [privacy](PRIVACY.md).

## Windows (experimental)

Download the installer or the portable version from the Releases page. The files are not signed, so Windows warns
about an unknown publisher; check them against `SHA256SUMS-windows`.

There is an installer and a portable version, which needs no installation but administrator rights at every start. The
installer is the better choice: only then does the part that talks to VPN servers give up its rights. The CI builds both
on Windows, see `.github/workflows/package.yml`.

The installer asks who may use the VPN: only you, or everyone who signs in to the computer. You can use it right away,
without signing out. Unattended setup takes `/VPNUSERS=me` or `/VPNUSERS=everyone`. `vpnctl` is on the `PATH`.
Uninstalling keeps your imported VPN profiles unless you choose otherwise; unattended, `/PURGE` deletes them.

## Install on Ubuntu 24.04

Packages for 64-bit ARM and for Fedora 43 are experimental: see the notes of a release.

Download the `.deb` and `SHA256SUMS` from the Releases page into one folder, then:

```bash
sha256sum --ignore-missing -c SHA256SUMS
sudo apt install ./vpnsuite_*_amd64.deb      # a package you built (below): ./dist/vpnsuite_*_amd64.deb
# Sign out and in again: installing with sudo lets your account control the VPN.
vpn-gui
```

Whoever installs it with `sudo` may control the VPN. To let another account: `sudo usermod -aG vpnsuite NAME`.

Or from a terminal:

```bash
vpnctl import office.ovpn            # or a WireGuard .conf file, or an https:// address of one
vpnctl connect office -u alice
vpnctl pause 15m
vpnctl resume
```

Scripts and unattended use: [docs/HEADLESS.md](docs/HEADLESS.md).

While paused your traffic is **not** protected. If the connection drops by itself, traffic is held back instead, until the
VPN is back or you pause or disconnect. Connecting again from that state keeps traffic held until the new tunnel is up, and
so does a timed pause that ends when the VPN is gone. Choosing another profile while connected or paused switches to it
the same way. On Linux, stopping or restarting the service or the computer leaves protected traffic blocked; on
Windows it removes the protection.

The Linux service needs `nftables`, which the package depends on. Without a working packet filter it does not connect.

## Security and releases

How the program protects itself and how to report a problem: [SECURITY.md](SECURITY.md) and
[what each state lets through](docs/SECURITY_MODEL.md). How versions and nightly builds are
made: [docs/RELEASING.md](docs/RELEASING.md).

## Build

[CONTRIBUTING.md](CONTRIBUTING.md) says how to build and test. `packaging/linux/build-deb.sh` builds the package.

Not supported yet: SOCKS proxies. Not planned: bridged (tap) and static-key
profiles, `fragment`, and Blowfish or 3DES encryption.
Commands in profiles (`up`, `PostUp`, plugins) are never run.

## Licence

GPL-3.0-only, with a permission to ship the Windows drivers of the WireGuard project: see
[LICENSE-EXCEPTION.md](LICENSE-EXCEPTION.md). The folder `engine/` is a package of its own under MPL-2.0.

Built with [Slint](https://slint.dev) and [OpenVPN 3 Core](https://github.com/OpenVPN/openvpn3).
OpenVPN is a trademark of OpenVPN Inc. WireGuard is a registered trademark of Jason A. Donenfeld. This project is not
affiliated with or endorsed by either.
