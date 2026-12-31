# vpnsuite-rs

A desktop VPN client with a **Pause** button. Pausing sends your traffic over the normal network while the VPN session stays
signed in, so resuming takes milliseconds and never asks for your password. Pause until you resume, or for a set time.

![Connection, telemetry, paused and log views](docs/images/views.png)

- **OpenVPN** servers, including older ones (AES-128-CBC), and **WireGuard**, in the kernel or in user space.
- Live speed graph, session details, log viewer, tray icon, light and dark theme.
- Full tunnels cover DNS, and block IPv6 when the VPN cannot carry it. `vpnctl leak-check` shows where traffic goes.
- After a crash or `kill -9`, routes and DNS are restored when the service restarts.

**Status:** Linux works. The Windows version is tested by the CI on a real Windows, but not yet with a VPN server.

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

Download the `.deb` and `SHA256SUMS` from the Releases page into one folder, then:

```bash
sha256sum --ignore-missing -c SHA256SUMS
sudo apt install ./vpnsuite_*_amd64.deb      # a package you built (below): ./dist/vpnsuite_*_amd64.deb
sudo usermod -aG vpnsuite "$USER"   # who may control the VPN; sign out and in again
vpn-gui
```

Or from a terminal:

```bash
vpnctl import office.ovpn            # or a WireGuard .conf file
vpnctl connect office -u alice
vpnctl pause 15m
vpnctl resume
```

While paused your traffic is **not** protected. If the connection drops by itself, traffic is held back instead, until the
VPN is back or you pause or disconnect.

## Security and releases

How the program protects itself and how to report a problem: [SECURITY.md](SECURITY.md). How versions and nightly builds are
made: [docs/RELEASING.md](docs/RELEASING.md).

## Build

See the commands in [CLAUDE.md](CLAUDE.md). `packaging/linux/build-deb.sh` builds the package.

Not supported yet: one-time codes and browser sign-in, proxies, PKCS#12 files. Not planned: bridged (tap) and static-key
profiles, `fragment`, and Blowfish or 3DES encryption.
Commands in profiles (`up`, `PostUp`, plugins) are never run.

## Licence

GPL-3.0-only, with a permission to ship the Windows drivers of the WireGuard project: see
[LICENSE-EXCEPTION.md](LICENSE-EXCEPTION.md). The folder `engine/` is a package of its own under MPL-2.0.

Built with [Slint](https://slint.dev) and [OpenVPN 3 Core](https://github.com/OpenVPN/openvpn3).
OpenVPN is a trademark of OpenVPN Inc. WireGuard is a registered trademark of Jason A. Donenfeld. This project is not
affiliated with or endorsed by either.
