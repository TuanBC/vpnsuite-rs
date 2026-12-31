# Changelog

All notable changes to VPN Suite, in the format of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/). Fixes of security problems are listed under **Security**.

## [Unreleased]

### Added

- Desktop VPN client for OpenVPN (OpenVPN 3 Core) and WireGuard, with a **Pause** button that keeps the session signed
  in. Graphical program `vpn-gui` and command line `vpnctl`.
- One-time codes: asked for by the profile (`static-challenge`), or by the server while signing in. `vpnctl respond`
  answers a waiting server. Checked by hand on Linux only.
- PKCS#12 (`.p12`) certificates, in the profile or in a file next to it. Checked by hand only.
- A warning at import for profiles that weaken security, and `vpnctl leak-check` and `vpnctl status` report routes that
  lead past the tunnel (TunnelVision).
- Linux package (`.deb`), tested as a sandboxed systemd service. It needs `nftables`. An upgrade does not restart a service
  that is protecting traffic. `vpn-daemon --recover` puts the network back if the service is gone.
- Windows installer and portable version, experimental: tested by the CI on Windows, but not yet with a VPN server.
- `vpnctl` is on the `PATH` on Windows.
- `vpnctl reconnect` takes up a connection that ended, keeping traffic blocked until it is up. `vpnctl connect` asks for a
  missing user name on a terminal, `--json` also gives errors as JSON, and `vpnctl stats` says when nothing is connected.
  Shell completions and manual pages (Linux package), and an example systemd unit for unattended connections
  (`docs/HEADLESS.md`).
- Packages for Ubuntu on 64-bit ARM and for Fedora 43, experimental: built and tested by the CI, not yet used on a real
  desktop.
- The Linux packages are built to be reproducible: without build times or paths of the build machine.
- Third-party licence notices in every package, and a bill of materials (SBOM) for the Linux and Windows files.
- Uninstalling on Windows keeps the imported profiles unless you say otherwise; unattended, `/PURGE` deletes them.

### Security

- Profiles are parsed and rebuilt from an allowlist, and commands in them are never run.
- The part that talks to OpenVPN servers, and user-space WireGuard, run without privileges on Linux. In the installed
  Windows version it has almost no rights.
- The Windows **portable** version is the exception: there the OpenVPN engine keeps administrator rights, so a flaw in
  it that a server can use would give the server those rights. Use the installer if you can.
- A connection that is lost holds traffic back instead of leaking it, also while connecting again.
- A packet filter refuses what goes around the tunnel: routes that a network hands out, programs bound to a network card,
  and, in a full tunnel, name lookups to the local network. On Linux, virtual machines and containers bridged onto the
  local network are not filtered: their traffic does not go through this computer. Its rules for the server's address
  and for name lookups have never run on Windows.
- Profiles that ask for a server check that cannot be made, or for a certificate that cannot be used, are refused instead
  of connecting without it.
- Windows programs are built with Control Flow Guard and marked compatible with CET shadow stacks.
