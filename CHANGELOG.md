# Changelog

All notable changes to VPN Suite, in the format of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/). Fixes of security problems are listed under **Security**.

## [Unreleased]

### Added

- Desktop VPN client for OpenVPN (OpenVPN 3 Core) and WireGuard, with a **Pause** button that keeps the session signed
  in. Graphical program `vpn-gui` and command line `vpnctl`.
- `vpnctl leak-check` also says when IPv6 should be blocked and is not, when the packet filter is missing or changed,
  and when a network that is to stay outside the VPN does not.
- The app's window can be used at its smallest size: it scrolls where the content is longer, and Rename, Delete and
  the sign-in work from the keyboard. Looked at on a virtual X display on Linux only.
- Import a profile from an `https://` address, in the app (**Import from a link**) and with `vpnctl import URL`. The
  app or `vpnctl` downloads it, never the service; the host that sent it and the VPN servers are shown before it is saved.
  Tested against a test server on Linux; on Windows it is built only.
- One-time codes: asked for by the profile (`static-challenge`), or by the server while signing in. `vpnctl respond`
  answers a waiting server. Tested end to end against an OpenVPN 2.6 server on Linux only.
- Sign-in with a browser (`WEB_AUTH`, `OPEN_URL`, pending authentication): the app shows the server's page and opens it
  only when you ask, `vpnctl connect` prints it. Tested against an OpenVPN 2.6 server with a stand-in for the web page,
  not with a real identity provider; on Windows it is built only.
- Settings per profile, in the app (**…** → **Settings**) and with `vpnctl options`: own DNS servers and MTU; for OpenVPN also UDP or
  TCP, one of the profile's servers, TLS 1.3 or newer, an HTTP proxy, and not giving up a first connection.
- Lists of networks per profile, in the app's settings of a profile and with `vpnctl options --outside` or `--only`:
  keep networks outside the VPN, or send only these through it. IPv4 and IPv6, held by routes and the packet filter,
  with warnings where the profile is offered and in the status. Tested on Linux with OpenVPN; not with WireGuard, and
  on Windows it is built only.
- A setting per profile to block the local network while connected (`vpnctl options NAME --local-network block`).
  DHCP and IPv6 neighbor discovery keep working; by default the local network stays reachable, as before. The VPN's
  own subnet and name servers are reached through the tunnel, also where the local network has the same addresses.
  Tested on Linux, IPv4 and IPv6; on Windows with IPv4 and a split tunnel only.
- **Replace from file** in the app, and `vpnctl replace NAME FILE`: another configuration for a profile, which keeps its
  name, settings and saved sign-in.
- The public key of a WireGuard profile is shown, in `vpnctl profiles` and in the app (the profile's Settings, and
  Details while connected).
- HTTP proxy for OpenVPN over TCP, from the profile's `http-proxy` or the setting, also one that asks for a user name and
  password (`vpnctl options NAME --proxy-sign-in`, or `auto` and the like in the profile). They are asked for when
  connecting and never read from a file; the log leaves out the header that carries them. Only Basic authentication was
  tested. SOCKS proxies are not supported. Through a proxy, Details and `vpnctl status` show the server by the name or
  address that the proxy is asked for.
- Where the local network stays reachable, the VPN's name servers, and a VPN subnet that is the same as the local
  network, are still reached through the VPN, also on Linux without systemd-resolved. Tested on Linux with IPv4.
- A full tunnel without a name server from the VPN says so and how to set one in the profile's settings.
- WireGuard tries the next address of a server name that has several, when one does not answer.
- On Linux without systemd-resolved, a split tunnel with name servers now warns that all name lookups go to them.
- On Linux, a first connection that fails says when NetworkManager reports a sign-in page (captive portal). Nothing is
  contacted for this. Not tried with a real portal.
- PKCS#12 (`.p12`) certificates, in the profile or in a file next to it. Tested end to end
  on Linux only.
- A warning at import for profiles that weaken security, and `vpnctl leak-check` and `vpnctl status` report routes that
  lead past the tunnel (TunnelVision).
- The first installation of the Linux package lets the account that installed it with `sudo` or `pkexec` control the VPN,
  as the Windows installer does, and says so.
- Linux package (`.deb`), tested as a sandboxed systemd service. It needs `nftables`. An upgrade does not restart a service
  that is protecting traffic. `vpn-daemon --recover` puts the network back if the service is gone.
- Windows installer, experimental: the CI connects the installed version to OpenVPN and WireGuard
  test servers with split tunnels over IPv4; full tunnels and IPv6 have not been tried there.
- `vpnctl` is on the `PATH` on Windows.
- Network changes are noticed at once, as the system reports them, and not only every two seconds: DNS settings that
  another program rewrote are put back sooner. A connection is also made again when the way to every server was lost and
  came back looking the same, as between two Wi-Fi networks with the same router address.
  On Linux, also when the computer gets a new address from the same router in place of the old one, which left a
  connection over TCP dead until the server's timeout.
- The app and `vpnctl` say so when the service is of a version that does not fit, as after an update. About shows the
  service's version.
- On Windows the service writes its log to a file of bounded size that only administrators can read, and notes its
  starts and stops in the event log.
- A crash of the service, the app or `vpnctl` is recorded in a local file and mentioned at the next start.
- `vpnctl diagnose`, and **Diagnostics** in the app, save a report about the system, the service and the connection into
  one anonymised file, also when the service does not run. Nothing is sent.
- **Export** and **Copy** of the log replace addresses, host, user and profile names and home directories with
  placeholders.
- `vpnctl log-detail` records details for a limited time.
- The app has desktop notifications (lost and restored connection, the end of a pause, a reminder during long pauses),
  which can be turned off; a settings view (theme, length of the Pause button, notifications, start at sign-in, connect
  on start); profile options to rename, sign in as someone else and forget the saved sign-in; a leak test; a searchable
  log that can be copied; custom and extended pauses; and keyboard shortcuts.
- The tray menu connects, lists the profiles and offers the same pause lengths as the window.
- Without a tray (as on a stock GNOME desktop), closing the window ends the app instead of losing it.
- Opening a profile while the app runs imports it there, several at once. On Windows the installer adds VPN Suite to
  "Open with" for `.ovpn` and `.conf`, and can start the app and put a shortcut on the desktop.
- A saved password is stored only after the server has accepted it.
- Choosing another profile while connected or paused switches to it (app, tray and `vpnctl connect`), holding
  traffic in between; a switch that fails ends Blocked.
- The connection that the app makes on start with a saved sign-in or none, and `vpnctl connect --retry` (used by the example systemd unit), are tried
  again with longer waits until they are up or you disconnect.
- A notification when the VPN cannot connect and traffic stays unprotected, and when it ends during a pause without a
  time.
- After sleep, the VPN contacts its server again at once, with traffic held until it is back.
- `vpnctl rename` gives a profile another name.
- `vpnctl logs` gives the date and the offset from UTC (ISO 8601, local time), `vpnctl status` gives lengths of time in
  words and says that traffic is unprotected while paused, and a service that cannot be reached is answered with what to
  check and start.
- `vpnctl reconnect` takes up a connection that ended, keeping traffic blocked until it is up. `vpnctl connect` asks for a
  missing user name on a terminal, `--json` also gives errors as JSON, and `vpnctl stats` says when nothing is connected.
  Shell completions and manual pages (Linux package), and an example systemd unit for unattended connections
  (`docs/HEADLESS.md`).
- Packages for Ubuntu on 64-bit ARM and for Fedora 43, experimental: built and tested by the CI, not yet used on a real
  desktop.
- The Linux packages are built to be reproducible: without build times or paths of the build machine.
- Stored profiles, the crash journal and the app's settings carry a format version. A profile that cannot be read, for
  example one from a newer version, is listed with the reason instead of vanishing, and is left unchanged.
- `vpn-daemon --recover` and the service's start also put the network back when the crash journal is damaged or from a
  newer version. systemd restarts the service however often it crashes, with waits of up to a minute.
- Third-party licence notices in every package, and a bill of materials (SBOM) for the Linux and Windows files.
- Uninstalling on Windows keeps the imported profiles unless you say otherwise; unattended, `/PURGE` deletes them.

### Security

- On Linux, a full tunnel and held traffic also refuse multicast DNS and LLMNR, which told the local network the names
  being looked up. Printers and other devices found that way need their address meanwhile.
- On Linux, the tunnel's name servers and domains are set again when something takes them from systemd-resolved.
- On Linux, held traffic can be connected again after a move to another network: the server's name is looked up at that
  network's name servers, and where none answers, the addresses of last time are used.

- The service refuses a tunnel setup from the OpenVPN engine or WireGuard session that names another network interface
  than the VPN's own, and applies its limits on routes, addresses and DNS entries before it touches the interface.
- Profiles are parsed and rebuilt from an allowlist, and commands in them are never run.
- The part that talks to OpenVPN servers, and user-space WireGuard, run without privileges on Linux. In the installed
  Windows version it has almost no rights.
- The Windows portable ZIP is no longer published: there the OpenVPN engine and the app keep administrator rights, so
  a flaw in either could give a server or profile those rights. Replace a copy from an earlier nightly build with the
  installer.
- A connection that is lost holds traffic back instead of leaking it, also while connecting again.
- Linux: traffic that the VPN protected stays blocked when the service is stopped, restarted or killed, and after a
  reboot once the service runs, until you connect again, disconnect or run `vpn-daemon --recover`. Removing the package
  restores the network. Windows restores the network when the service ends, as before.
- A saved password is sent only to the servers, certificate authority and HTTP proxy that it was typed for. When
  another user of the VPN service replaces a shared profile or changes its proxy, the app asks again and shows where the
  password would go. A sign-in saved before this is asked for once.
- Connecting again while traffic is blocked does not open the local network before the new tunnel is there, also if
  the attempt fails. An exception for the server that could not be removed is removed later, and the packet filter is
  restored even while the rest of the tunnel cannot be.
- A packet filter refuses what goes around the tunnel: routes that a network hands out, programs bound to a network card,
  and, in a full tunnel, name lookups to the local network. On Linux, virtual machines and containers bridged onto the
  local network are not filtered: their traffic does not go through this computer. Its rules for name
  lookups have never run on Windows.
- Profiles that ask for a server check that cannot be made, or for a certificate that cannot be used, are refused instead
  of connecting without it.
- On Windows, removing somebody from the `vpnsuite` group takes effect on their next command, not only when the service
  starts again.
- Windows programs are built with Control Flow Guard and marked compatible with CET shadow stacks.
- What the OpenVPN engine sends the service is limited in line length and in what may wait to be processed, so that an
  engine gone wild cannot use up the service's memory.
- Passwords and keys are wiped from more of the memory they pass through, the service and its helpers write no core
  dumps on Linux, and the Windows setup tells the system to keep the service and the engine out of its error reports
  (not the portable version, which changes no such setting).
- What the OpenVPN engine or a library of it prints to standard error is only written to the log, never read as a
  message of the engine.
- Inside a `<connection>` block of a profile only the settings of one server's connection are kept, and none with a
  path.
- A profile that turns off encryption, message authentication or the check of certificates' signatures no longer
  connects unless you allow it for that profile (`vpnctl options NAME --security allow-weak`, or its Settings in the
  app). The same holds where the server turns one of these off. `--security strict` asks for modern settings. A profile that may send a proxy's password unencrypted says so.
- A server's sign-in page is offered only if it is `https`, unless you allow `http` for the profile, and never if its
  address is this computer or a link-local one.
- Before a profile from a link is saved, every server it names is shown, with its proxy, name servers and routes.
- Text from a server can no longer set the priority of a line in the system journal.
- Linux: stopping the service no longer removes `/run/wireguard` with the sockets of other programs in it.
