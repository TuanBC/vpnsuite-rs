# Changelog

All notable changes to VPN Suite, in the format of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/). Fixes of security problems are listed under **Security**.

## [Unreleased]

### Added

- Desktop VPN client for OpenVPN (OpenVPN 3 Core) and WireGuard, with a **Pause** button that keeps the session signed
  in. Graphical program `vpn-gui` and command line `vpnctl`.
- Linux package (`.deb`), tested as a sandboxed systemd service.
- Windows installer and portable version, experimental: tested by the CI on Windows, but not yet with a VPN server.
- `vpnctl` is on the `PATH` on Windows.
- Third-party licence notices in every package, and a bill of materials (SBOM) for the Linux and Windows files.
- Uninstalling on Windows keeps the imported profiles unless you say otherwise; unattended, `/PURGE` deletes them.

### Security

- Profiles are parsed and rebuilt from an allowlist, and commands in them are never run.
- The OpenVPN engine and user-space WireGuard run without privileges.
- A connection that is lost holds traffic back instead of leaking it.
- Windows programs are built with Control Flow Guard and marked compatible with CET shadow stacks.
