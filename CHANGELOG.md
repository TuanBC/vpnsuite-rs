# Changelog

All notable changes to VPN Suite, in the format of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/). Fixes of security problems are listed under **Security**.

## [Unreleased]

### Added

- Desktop VPN client for OpenVPN (OpenVPN 3 Core) and WireGuard, with a **Pause** button that keeps the session signed
  in. Graphical program `vpn-gui` and command line `vpnctl`.
- One-time codes: asked for by the profile (`static-challenge`), or by the server while signing in. `vpnctl respond`
  answers a waiting server. Checked by hand on Linux only.
- Sign-in with a browser (`WEB_AUTH`, `OPEN_URL`, pending authentication): the app shows the server's page and opens it
  only when you ask, `vpnctl connect` prints it. Tested against an OpenVPN 2.6 server with a stand-in for the web page,
  not with a real identity provider; on Windows it is built only.
- Settings per profile, with `vpnctl options` (not yet in the app): own DNS servers and MTU; for OpenVPN also UDP or
  TCP, one of the profile's servers, TLS 1.3 or newer, an HTTP proxy, and not giving up a first connection.
- HTTP proxy for OpenVPN over TCP, from the profile's `http-proxy` or the setting. Proxies that need a sign-in are refused,
  and SOCKS proxies are not supported.
- WireGuard tries the next address of a server name that has several, when one does not answer.
- On Linux without systemd-resolved, a split tunnel with name servers now warns that all name lookups go to them.
- On Linux, a first connection that fails says when NetworkManager reports a sign-in page (captive portal). Nothing is
  contacted for this. Not tried with a real portal.
- PKCS#12 (`.p12`) certificates, in the profile or in a file next to it. Checked by hand only.
- A warning at import for profiles that weaken security, and `vpnctl leak-check` and `vpnctl status` report routes that
  lead past the tunnel (TunnelVision).
- The first installation of the Linux package lets the account that installed it with `sudo` or `pkexec` control the VPN,
  as the Windows installer does, and says so.
- Linux package (`.deb`), tested as a sandboxed systemd service. It needs `nftables`. An upgrade does not restart a service
  that is protecting traffic. `vpn-daemon --recover` puts the network back if the service is gone.
- Windows installer and portable version, experimental: tested by the CI on Windows, but not yet with a VPN server.
- `vpnctl` is on the `PATH` on Windows.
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
