# vpnsuite-rs plan

A desktop VPN client for Linux and Windows with a first-class **Pause / Resume** button. OpenVPN comes first, WireGuard is
the second backend. Both share one privileged daemon, one route/DNS engine and one Slint UI.

Status words: **done** means tested here, **built** means written but not tested on its target, **open** means not started.

## Architecture

```text
vpn-gui (Slint, unprivileged, tray)      vpnctl (headless)
        └──────────── JSON lines over a Unix socket / named pipe ───────────┐
vpn-daemon (root / Windows service)                                         │
   ├── controller   one task, owns the session; all changes are sequential ◄┘
   ├── core-net     routes, DNS, IPv6 guard, packet filter, crash journal
   └── backend      asks for changes, never makes them
         ├── OpenVPN     ovpn3-engine, a process without privileges
         └── WireGuard   the kernel, or wg-userspace, also without privileges
```

| Path | Role |
| :--- | :--- |
| `crates/protocol` | IPC types, `.ovpn` parser and sanitizer |
| `crates/core-net` | Journaled route, DNS, IPv6 and packet filter changes; the only code that alters the system |
| `crates/backend` | The contract between the daemon and a tunnel protocol |
| `crates/backend-openvpn`, `crates/backend-wireguard` | The two protocols |
| `crates/daemon` | Session state machine, telemetry, logs, local socket |
| `crates/gui`, `crates/cli` | `vpn-gui` and `vpnctl` |
| `engine/` | The package `ovpn-engine`: a Rust library and `ovpn3-engine`, a C++ helper around OpenVPN 3 Core |
| `tests/` | Network-namespace lab with real servers, end-to-end tests |

### What Pause does

Pause removes the tunnel's routes and restores DNS. The session and the interface stay up, so resume needs no sign-in.
Traffic is **not protected** while paused, and the UI says so.

### What happens when the VPN ends by itself

While it reconnects, routes stay in place and traffic waits. If the session ends for good without the user asking (rejected
password, wrong certificate, crashed engine) after it had protected traffic, the state becomes **Blocked**: traffic is
refused until the user connects again or disconnects. Behind every tunnel route stands a second one that refuses the
traffic, so there is no gap even when the tunnel disappears suddenly. Connecting again from Blocked stays blocked until the
new tunnel is up, and a timed pause that cannot end in protection ends in Blocked. A session that ends during an open-ended
pause ends Disconnected, because the user had opened the traffic. On Linux only Pause and Disconnect open the network
again: that traffic is protected is kept in the journal, so a stopped, restarted or killed service, and a rebooted
computer, come back Blocked. Windows does not have this yet. [SECURITY_MODEL.md](SECURITY_MODEL.md) has every state.

### What routes cannot hold

A network can hand out more specific routes, and a program can bind to a network card. A packet filter (nftables, Windows
filters) stands next to the routes for that: the server is reachable only by the VPN's programs on the profile's ports
(with WireGuard on Windows by any program: a driver has no program to name), name lookups pass only through a full tunnel,
and only private and link-local networks count as local. The filter is journaled like a route, installed only while traffic
is protected, and removed by Pause and Disconnect (on Windows also by stopping the service). On Linux it leaves containers, virtual
machines and other tunnels' private networks reachable. A package upgrade does not restart a service that is protecting
traffic. Linux needs `nftables`; without a filter, connecting fails. See [SECURITY.md](../SECURITY.md) for the limits.

While traffic is held, the system's lookups lead nowhere, so the daemon reads the hosts file and asks the name servers
from before the VPN for the server's address. **Open:** blocking from boot until the service runs, and across a restart
on Windows. **Open:** OpenVPN 3 Core keeps the addresses of a session, so a server
that moves while connected needs a new connection.

## Part A: OpenVPN

| Milestone | Status |
| :--- | :--- |
| **M1** Daemon, route flip, journal | **done** on Linux: `SIGKILL` while connected and while paused restores routes and DNS |
| **M2** Telemetry, logs, auto-resume | **done** on Linux, with IPv4, IPv6 and DNS leak checks |
| **M3** Slint UI: four views, tray, `AboutSlint` | **done** on Linux. The file dialogs (import, export) are not tested: they need a desktop portal |
| **M4** Packages, soak tests | `.deb` **done**, tested as a sandboxed service under systemd. A change of network (group `network` of `tests/integration.sh`), a killed service (group `crash`) and repeated pause and resume (`tests/soak.sh`) are tested. `.deb` for arm64 and `.rpm` for Fedora are built, installed and tested by CI jobs (experimental: not used on a real desktop); the `.deb` builds the same twice on one machine; line coverage and property tests. `tests/soak.sh` repeats sessions for as long as asked, weekly for 20 minutes. **Open:** a soak test over days, more distributions (Debian, AUR, Nix) |
| VPN Gate | Tested against SoftEther, the server software VPN Gate runs, with an original VPN Gate client certificate. All 97 profiles listed on 2026-12-31 import. **Open:** a session with a public server; the cloud container only lets web traffic out |
| Leak protection (packet filter, DNS, server exception) | **done** on Linux, groups `blocked` and `filter` in `tests/integration.sh`, and `leaks`, which captures the wire and names what is still open (first connect, and boot until the service runs); containers and another VPN only with stand-ins |
| Windows: routes, DNS, IPv6 guard, firewall filters | **done** for what CI runs on a real Windows (`windows_live`): routes, firewall filters, DNS rules, crash recovery. Not run there: the full-tunnel test, which needs a spare adapter. The filter rule for the server's address is needed by the end-to-end run with the local network blocked, but not checked by itself. **Built** only, never run on Windows: the filter rules for name lookups, and the lookup past the tunnel (unit tests). Needs Windows 10 2004 or newer |
| Windows: service, named pipe, OpenVPN 3 engine, WireGuardNT | **done** for split tunnels over IPv4: `tests/windows-e2e.ps1` connects the installed version through the service and named pipe to OpenVPN and WireGuard (WireGuardNT) test servers on a real Windows. **Not tested on Windows:** a full tunnel, IPv6, a server across the internet, the portable version with a server. Under Wine the engine runs a complete session with a real server through a stand-in for `wintun.dll` (`tests/windows-engine/run.sh`) |
| Windows: installer, CI job | **done** for what CI runs: builds the installer and the portable ZIP (tried but not published: it leaves the engine and the app administrator rights), then `tests/windows-package.ps1` installs, uses and removes it, and `tests/windows-portable.ps1` runs the portable one. **Not tested:** the window of `vpn-gui`, a restart of Windows, sleep, and a desktop edition on someone's own computer |

Known gaps: the UI uses about 30 MB of memory, above the 9–17 MB goal. Tap and SOCKS proxies are not
supported.

Browser sign-in (`WEB_AUTH`, `OPEN_URL`, pending authentication) is **built**: group `signin` of `tests/integration.sh`
passes against an OpenVPN 2.6 server with a stand-in for the page; no real identity provider was tried, and the app's
button was not clicked in a running window. Settings per profile and HTTP proxies are **done** on Linux (group `options`,
with a lab proxy). The app's page for these settings is **built**: tested on the testing backend of Slint.

Importing a profile from an `https` address is **built**: unit tests against a server in the test process; no public
server was tried, and the app's dialog was not used in a running window. Lists of networks kept outside the VPN, or alone
inside it, are **done** on Linux (group `routing`, IPv6 in a virtual machine); WireGuard is covered by group `wireguard`;
**open:** Windows.

One-time codes (`static-challenge`, the dynamic challenge `CRV1`, and `CR_TEXT` questions during sign-in) are **built**. On
2026-12-31 the daemon, `vpnctl` and the engine passed a session of each kind with an OpenVPN 2.6 server, run by hand on
Linux, and the app's dialogs were checked against a stand-in for the daemon. With `static-challenge ... concat` the code is
part of the password; the engine does not let OpenVPN 3 send it again when the server refuses its session token (checked by
hand with the engine alone against an OpenVPN 2.6 server with `auth-gen-token`). The group `codes` of
`tests/integration.sh` covers each kind, and the session token, with an OpenVPN 2.6 server. Without a session token, OpenVPN 3
signs in again with the used code after a lost session; the server refuses it and the session ends Blocked.

PKCS#12 bundles are **built**. The client puts the file into the profile as `<pkcs12>`, and the engine helper, which has no
privileges, turns it into PEM in memory. Checked by hand on 2026-12-31 with bundles from OpenSSL 3 (AES, and RC2 with
`-legacy`) against an OpenVPN 2.6 server; the AES one also with the Windows build under Wine. The MinGW build used under Wine
has OpenSSL without the legacy provider, so it cannot read RC2 bundles. The released engine is built with MSVC and vcpkg,
whose static OpenSSL has that provider built in, going by its build files: RC2 bundles should work there, but that is not
built or tested here. The group `pkcs12` of `tests/integration.sh` covers bundles with AES, RC2 and an empty passphrase, and
one with an intermediate certificate, on Linux.

### Old OpenVPN profiles

Tested on 2026-12-31 against OpenVPN 2.6 servers with old settings. AES-CBC with SHA-1 or SHA-256, `tls-auth`, TCP, `net30`
and TLS 1.2 work, and so does compression: we accept compressed data but never compress what we send, because its size would
reveal its content. Blowfish (`BF-CBC`), 3DES and the like stay unsupported (owner's decision, 2026-12-31): importing such a
profile warns, connecting works if the server also offers AES, and otherwise the reason is given. `fragment`, bridged (tap)
and static-key profiles are refused at import with the reason. The group `old` in `tests/integration.sh` covers this.

OpenVPN 3 does not enforce `ns-cert-type`: it also accepts a certificate without the Netscape type. A profile whose only
server check this is, is refused at import; beside `remote-cert-tls`, `verify-x509-name` or the like it is left out with a
warning (unit tests). Old PKIs that need it have to name the server with `verify-x509-name`.

### Security checks

`scripts/security-scan.sh` runs the same checks locally and in CI, on every push and weekly: Semgrep (the public rules of
one commit of `semgrep/semgrep-rules`, plus `.semgrep/rules.yml` for this project's own), Trivy, cargo-deny, gitleaks,
zizmor, actionlint, cppcheck, ShellCheck, and searches for binaries, invisible characters and unsafe downloads. Clang's
static analyzer checks the engine. All of them are free and open source, and `scripts/ci.sh` runs the Linux checks without
GitHub. Actions and Semgrep's rules are pinned to commits, scanners to checksums. Every check was tried against a planted
problem.

The C libraries and drivers that ship are in no lock file, so releases and nightlies scan their SBOMs with grype, and the
programs are built with `cargo auditable`, so that scanners can read their crates. CI fuzzes what reads hostile input
(`fuzz/`). A weekly workflow runs longer fuzzing and the end-to-end tests with a sanitized engine, and checks what was
published and what is pinned by hand (`.github/workflows/watch.yml`).

**Attack review (2026-12-31).** An independent review attacked the code with proofs of concept and about 27 million fuzzing
runs. It found no way to root, no access to root's files and no memory error, but 11 problems, all fixed. The worst: anyone
on the way to the server could end a session with a wrong certificate, and traffic went out unprotected. The group `attacks`
in `tests/integration.sh` repeats these attacks.

Not covered: no scanner reads the version of the vendored OpenVPN 3 Core from the programs. The SBOMs name it, so that
grype finds its CVEs there, the CVE database is searched for it by name, and the weekly run
reports a new release, but updating the pin in `scripts/fetch-openvpn3-core.sh` is by hand. Scanners find known patterns; they do not prove that there are no vulnerabilities.

Decisions that differ from the first draft:

- **OpenVPN 3 on every platform.** The first draft allowed OpenVPN 2.6 with its management interface on Windows. The owner
  decided against it (2026-12-31): Windows uses the same `ovpn3-engine`, with its own Wintun adapter through Core's external
  tun hook. OpenVPN 2.6 is only the server in our tests.
- **OpenVPN 3 Core library instead of `openvpn3-linux`.** Core hands routes and DNS to the caller. That is what makes the
  route flip and the journal possible. `openvpn3-linux` applies them itself, and its own pause drops the connection.
- **Slint `Path` instead of `slintplot`** for the graph: one less dependency.

## Part B: WireGuard

Goal: a second backend without rewriting the daemon, the IPC protocol, `core-net` or the UI.

### Drivers

| Platform | First choice | Fallback |
| :--- | :--- | :--- |
| Linux | Kernel WireGuard over netlink | `boringtun` in user space, for containers and restricted hosts |
| Windows | `wireguard-nt` with the signed `wireguard.dll` | `boringtun` + `wintun` |
| Android / iOS (later) | `boringtun` behind `VpnService` / `NEPacketTunnelProvider` | |

Crates as of 2026-12: `nl-wireguard` is a release candidate (1.0.0-rc1), so pin it exactly, or use `wireguard-control` 2.0
(LGPL-2.1). `boringtun` 0.7 is stable. `wireguard-nt` 0.5 is from 2024: review it before relying on it.

### `TunnelSession`

The contract is in `crates/backend`. A backend reports events: *protect this address*, *create an interface*, *here is the
tunnel configuration*, *connected*, *retrying*, *statistics*, *ended*. The daemon answers and does the work through `core-net`.
It differs from the first draft in one way: there is no `pause_routes()` in a backend. Pausing is the same for every protocol,
so it exists once, in the daemon. A backend only offers `set_dormant()`, for a pause in which nothing at all is sent.

### Where WireGuard differs

- **No connected state.** A wrong key or a blocked port is silent. Show *Connected* only after the first handshake, and
  *Reconnecting* when sent data has been unanswered for 20 s: a live peer always answers within 10. Never report success just because the
  interface exists.
- **The kernel interface outlives a crash.** An OpenVPN tun disappears with its process, a kernel WireGuard interface does
  not. The journal must record it before creation, and recovery must delete it.
- **`.conf` files can run commands.** `PreUp`, `PostUp`, `PreDown` and `PostDown` are shell commands that `wg-quick` runs as
  root. Never run them; warn on import, as for OpenVPN's `up`. `SaveConfig`, `Table` and `FwMark` are ignored with a warning.
- **`AllowedIPs` is both a route list and a filter.** `0.0.0.0/0` and `::/0` become `full_ipv4` / `full_ipv6`; everything else
  becomes routes. The full list always goes to the driver.
- **Endpoints may be host names.** Resolve before the routes go in, pin the address outside the tunnel through
  `core-net::protect`, and resolve again after long silence.

### What Pause means for WireGuard

- **Default (fast resume):** remove the `0.0.0.0/0, ::/0` overrides, pushed routes and DNS. The interface, keys and peers
  stay. `PersistentKeepalive`, if set, keeps running. Resume restores the routes; there is nothing to sign in to.
- **Silent pause (`vpnctl pause --dormant`, or the switch in the app):** also forget the peers, so nothing is sent at all.
  Resume needs a new handshake, usually one round trip.

### Milestones

| | Scope | Done when |
| :--- | :--- | :--- |
| **WG-0** | Move the OpenVPN engine into `backend-openvpn` behind `TunnelSession` | All existing tests pass unchanged |
| **WG-1** (2–3 days) | Parse and validate `.conf`: `[Interface]`, `[Peer]`, `AllowedIPs`, `Endpoint`, `PersistentKeepalive`, `MTU`, `DNS`, `PresharedKey` | Hooks never survive parsing; keys never appear in logs, `Debug`, IPC replies or exports |
| **WG-2** (~1 week) | Interface on Linux and Windows, wired into the journal | `SIGKILL` at any point leaves no interface, route or DNS change after restart |
| **WG-3** (3–4 days) | Pause/resume, leak checks, speed graph, last handshake | The OpenVPN end-to-end groups also pass for WireGuard |
| **WG-4** (later) | Split tunneling: IP/CIDR exclusions first, then domain rules | To be specified |

**Testing.** Run the group `wireguard` in `tests/vm.sh`, once as it is (kernel) and once with `WG_DRIVER=userspace`. boringtun
needs a kernel with IPv6, cannot change an existing peer, and reports the age of a handshake instead of its time; the
session code allows for all three. The Windows driver needs Windows.

### Licences and attribution

- **Decided on 2026-12-31:** GPL-3.0-only with an additional permission under section 7 (`LICENSE-EXCEPTION.md`), and MPL-2.0 for
  `engine/`. OpenVPN 3 Core is MPL-2.0 or AGPLv3, Slint is used under GPLv3, `boringtun` is BSD-3, `wireguard-control` LGPL-2.1
  or later.
- Why the permission: `wireguard.dll` and `wintun.dll` may be distributed unchanged beside software that uses only the functions
  in their header files, but their licence forbids reverse engineering, and GPLv3 allows no such extra restriction on a combined
  work. The permission covers only our own code. That is enough as long as no GPL code of others is in the programs that load
  these files: Slint is only in `vpn-gui`, which does not. Keep it that way. This is not legal advice.
- Outside contributors keep the copyright of their code. To be able to change the licence later, for example for Apple's App
  Store, ask them for permission from the start.
- Third-party files come only from the official downloads. `packaging/windows/hashes.iss` pins their SHA-256.
- README and About dialog must state: *WireGuard is a registered trademark of Jason A. Donenfeld.* OpenVPN is a trademark of
  OpenVPN Inc. The project is affiliated with neither.
- The app is called **VPN Suite**, like the repository, because it covers more than OpenVPN.

## Part C: the OpenVPN engine as a package of its own

**Done** on 2026-12-31, except publishing: the folder `engine/` is the package `ovpn-engine`.

No existing Rust package lets a desktop program decide about routes and DNS itself *and* runs OpenVPN 3 Core in a separate
process without privileges. `openvpn-connect` uses Core's own route handling on desktop and replaces OpenSSL;
`openvpn-rust-bindings` is for programs with their own network stack and does not announce a server's address before it
connects. So ours is worth sharing.

- It offers OpenVPN 3 only, like VPN Suite itself (owner's decision, 2026-12-31).
- It stays in this repository, as one crate with the library (`src`), the C++ helper (`cpp`) and a small example client. It
  moves to its own repository when others depend on it or contribute to it; that is then a move of one folder.
- **It must not depend on any other crate of this workspace.** `backend-openvpn` is a thin adapter on top of it.
  `scripts/security-scan.sh package` checks this and builds the package alone; the group `package` in `tests/integration.sh`
  tests its example client against a real server.
- Licence: MPL-2.0, like OpenVPN 3 Core (owner's decision, 2026-12-31). The name `ovpn-engine` is not approved yet; avoid the
  OpenVPN trademark.
- **Nothing is published to crates.io before the owner has approved the name.** A published version is public
  and cannot be fully removed.

## Backlog

Wanted perhaps later, not being built now.

### A kill switch that stays on after a reboot or a service stop (Linux first)

- **Today:** traffic is blocked when a connection drops, and on Linux stays blocked when the service is stopped,
  restarted or killed and after a reboot, once the service runs. Until then the network is normal, and before the first
  connection nothing is blocked
  ([SECURITY_MODEL.md](SECURITY_MODEL.md)).
- **Idea:** an opt-in setting, off by default: no traffic outside the VPN from boot on.
- **Why not now:** it only matters when any traffic outside the VPN is a problem, and it can leave a computer without a
  network when the server is down or the program has a bug.
- **Needed if built:** rules that are in place before the network comes up, a documented command that turns it off
  without the app or the service, a way to sign in to a hotel or airport network, and tests for reboot, service stop,
  upgrade and removal of the package.
