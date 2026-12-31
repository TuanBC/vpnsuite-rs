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
   ├── core-net     routes, DNS, IPv6 guard, crash journal
   └── backend      asks for changes, never makes them
         ├── OpenVPN     ovpn3-engine, a process without privileges
         └── WireGuard   the kernel, or wg-userspace, also without privileges
```

| Path | Role |
| :--- | :--- |
| `crates/protocol` | IPC types, `.ovpn` parser and sanitizer |
| `crates/core-net` | Journaled route, DNS and IPv6 changes; the only code that alters the system |
| `crates/backend` | The contract between the daemon and a tunnel protocol |
| `crates/backend-openvpn`, `crates/backend-wireguard` | The two protocols |
| `crates/daemon` | Session state machine, telemetry, logs, local socket |
| `crates/gui`, `crates/cli` | `vpn-gui` and `vpnctl` |
| `engine/` | `ovpn3-engine`, a C++ helper around OpenVPN 3 Core |
| `tests/` | Network-namespace lab with real servers, end-to-end tests |

### What Pause does

Pause removes the tunnel's routes and restores DNS. The session and the interface stay up, so resume needs no sign-in.
Traffic is **not protected** while paused, and the UI says so.

### What happens when the VPN ends by itself

While it reconnects, routes stay in place and traffic waits. If the session ends for good without the user asking (rejected
password, wrong certificate, crashed engine), the state becomes **Blocked**: traffic is refused until the user connects again
or disconnects. Behind every tunnel route stands a second one that refuses the traffic, so there is no gap even when the
tunnel disappears suddenly. Only Pause and Disconnect allow normal traffic, and a restart of the service after a crash, which
restores the network.

## Part A: OpenVPN

| Milestone | Status |
| :--- | :--- |
| **M1** Daemon, route flip, journal | **done** on Linux: `SIGKILL` while connected and while paused restores routes and DNS |
| **M2** Telemetry, logs, auto-resume | **done** on Linux, with IPv4, IPv6 and DNS leak checks |
| **M3** Slint UI: four views, tray, `AboutSlint` | **done** on Linux. The file dialogs (import, export) are not tested: they need a desktop portal |
| **M4** Packages, soak tests | `.deb` **done**, tested as a sandboxed service under systemd. Wi-Fi/LAN switch, forced kill and 200 pause/resume cycles pass. **Open:** a soak test over days, other distributions |
| VPN Gate | Tested against SoftEther, the server software VPN Gate runs, with an original VPN Gate client certificate. All 97 profiles listed on 2026-12-31 import. **Open:** a session with a public server; the cloud container only lets web traffic out |
| Windows: routes, DNS, IPv6 guard, firewall filters | **built**: compiles, and its logic has tests, but it has never run on Windows. Needs Windows 10 2004 or newer |
| Windows: service, named pipe, OpenVPN 3 engine, WireGuardNT | **built**, never run on Windows. Under Wine the pipe works, and the engine runs a complete session with a real server through a stand-in for `wintun.dll` (`tests/windows-engine/run.sh`) |
| Windows: installer, CI job | written, never built or run. `tests/windows-package.ps1` checks an installation |

Known gaps: the UI uses about 30 MB of memory, above the 9–17 MB goal. One-time codes, browser sign-in, proxies, tap and
PKCS#12 are not supported.

### Old OpenVPN profiles

Tested on 2026-12-31 against OpenVPN 2.6 servers with old settings. AES-CBC with SHA-1 or SHA-256, `tls-auth`, TCP, `net30`
and TLS 1.2 work. To do, right after the Windows merge, each with a permanent test:

- **Compression** (`comp-lzo`, `compress`): today the app says "Connected", but no traffic passes. Accept compressed data from
  the server (`compressionMode = "asym"`, tried and works), only when the profile or server uses it. Never compress what we
  send: that can leak information about it.
- **Blowfish (`BF-CBC`) and 3DES stay unsupported** (owner's decision, 2026-12-31). Warn at import if a profile names them, but
  do not refuse it, because a newer server may still agree on AES. If it does not, say that the encryption is outdated;
  today the message wrongly blames the password.
- **`fragment`**, which OpenVPN 3 does not support, is refused at import with the reason, like `tap` and static keys already.

### The engine on Windows

It is the same program with the same protocol. Only `src/tun_linux.hpp` and `src/tun_windows.hpp` differ. OpenVPN 3 Core has
its own Windows code, but that sets addresses, routes, DNS and filters itself. So the core is built with
`OPENVPN_EXTERNAL_TUN_FACTORY` and gets a tun client of ours, which drives Wintun through the official `wintun.dll`. The adapter
belongs to the process: it stays while the core reconnects, and Windows removes it when the engine ends.

**Privileges.** Making the adapter needs full rights. The daemon starts the engine as "Local Service" and lends its own rights
to the first thread only. Once the adapter exists, the engine returns them, removes every remaining privilege, lowers itself to
low integrity, forbids itself to start programs or to run generated code, and checks the result, all before it reads any input.
This is how Chromium starts its sandbox, but it is **untested**: Wintun may refuse a borrowed right. The installer therefore
installs the driver beforehand, with full rights. `vpn-daemon run --console --keep-administrator` tells the two cases apart.

### The service on Windows

- **LocalSystem**, because routes, firewall filters and tunnel drivers need it.
- **Who may control it:** administrators and the group `vpnsuite`, as on Linux. "Everyone at the keyboard" would let one user
  of a shared computer redirect the others' traffic. The price: the user has to sign in again after the installation.
- **`wireguard-nt` crate reviewed and not used:** version 0.5.0 panics on peers without an endpoint, prints private keys with
  `Debug`, and cannot change a peer without ending its session. The five functions of `wireguard.dll` are bound directly.

### Security checks

`scripts/security-scan.sh` runs the same checks locally and in CI, on every push and weekly: Semgrep (public rules plus
`.semgrep/rules.yml` for this project's own), Trivy, cargo-deny, gitleaks, zizmor, cppcheck, ShellCheck, and searches for
binaries, invisible characters and unsafe downloads. Clang's static analyzer checks the engine. All of them are free and
open source, and `scripts/ci.sh` runs everything without GitHub. Actions are pinned to commits, scanners to
checksums. Every check was tried against a planted problem.

**Attack review (2026-12-31).** An independent review attacked the code with proofs of concept and about 27 million fuzzing
runs. It found no way to root, no access to root's files and no memory error, but 11 problems, all fixed. The worst: anyone
on the way to the server could end a session with a wrong certificate, and traffic went out unprotected. The group `attacks`
in `tests/integration.sh` repeats these attacks.

Not covered: no scanner recognises the vendored OpenVPN 3 Core, so watch its releases and update the pin in
`scripts/fetch-openvpn3-core.sh`. Scanners find known patterns; they do not prove that there are no vulnerabilities.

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

- The project is GPLv3 (`LICENSE`). OpenVPN 3 Core is MPL-2.0 or AGPLv3, Slint is used under GPLv3, `boringtun` is BSD-3.
- **Decide before shipping Windows builds:** `wireguard.dll` and `wintun.dll` may be distributed unchanged, beside software that
  uses only the functions in their header files. But their licence forbids reverse engineering and other uses, and GPLv3 allows
  no such extra restrictions on a combined work. Their sources are GPLv2 only, which does not fit GPLv3 either. Loading a library
  into a program probably makes them one work. Two ways out: an additional permission under section 7 of the GPLv3 that names
  both files, given by the copyright holder of this project; or, for the engine, a licence like MPL-2.0 (see Part C), which has no
  such rule. Without either, leave the two files out of the Windows package. This is not legal advice.
- Third-party files come only from the official downloads. `packaging/windows/hashes.iss` pins their SHA-256.
- README and About dialog must state: *WireGuard is a registered trademark of Jason A. Donenfeld.* OpenVPN is a trademark of
  OpenVPN Inc. The project is affiliated with neither.
- The app is called **VPN Suite**, like the repository, because it covers more than OpenVPN.

## Part C: the OpenVPN engine as a package of its own

Decided on 2026-12-31. Starts after the Windows service is merged, because both change the same files.

No existing Rust package lets a desktop program decide about routes and DNS itself *and* runs OpenVPN 3 Core in a separate
process without privileges. `openvpn-connect` uses Core's own route handling on desktop and replaces OpenSSL;
`openvpn-rust-bindings` is for programs with their own network stack and does not announce a server's address before it
connects. So ours is worth sharing.

- **It offers both OpenVPN 2.6 and OpenVPN 3 behind one interface**, and the caller chooses. OpenVPN 3 comes with the
  package; OpenVPN 2.6 is the `openvpn` program that the user has installed. Both report the same events, both run without
  changing routes or DNS, and both must pass the same end-to-end tests.
- It stays in this repository, as one crate with the library, the C++ helper and a small example client. It moves to its own
  repository when others depend on it or contribute to it.
- **It must not depend on any other crate of this workspace.** `backend-openvpn` becomes a thin adapter on top of it. CI
  checks this.
- Licence: MPL-2.0 is proposed, like OpenVPN 3 Core. Name: open; avoid the OpenVPN trademark.
- **Nothing is published to crates.io before the owner has approved the name and the licence.** A published version is public
  and cannot be fully removed.
