# vpnsuite-rs

The app is **VPN Suite**. Package, service, group and paths use `vpnsuite`; crates start with `vpnsuite-`; environment
variables with `VPNSUITE_`. Only `ovpn3-engine` keeps an OpenVPN name, because it is specific to OpenVPN 3.

Desktop VPN client with Pause/Resume. Rust workspace, Slint UI, C++ helper around OpenVPN 3 Core. The plan, its status and
the reasons behind decisions are in `docs/PLAN.md`; update its status when a milestone changes.

## Commands

```bash
scripts/fetch-openvpn3-core.sh                # once: pinned OpenVPN 3 Core into engine/third_party
cmake -S engine -B engine/build/engine -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build engine/build/engine
cargo build --release
cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings          # Windows: compiles only
tests/integration.sh                          # root; all groups in parallel, about 30 s
tests/integration.sh network                  # one group: basics, package, pause, network, crash, blocked, filter, attacks, old, ipv6, wireguard, signin, codes, pkcs12, options, routing, leaks
scripts/build-engine-windows.sh                # ovpn3-engine.exe with MinGW
tests/windows-engine/run.sh                    # root; runs it under Wine with a stand-in for wintun.dll
packaging/linux/build-deb.sh                  # dist/vpnsuite_*.deb
scripts/package-windows.sh                    # only on Windows (CI does it): installer and portable ZIP
scripts/package.sh                            # all files of a release, in dist/release
KERNEL_DIR=... tests/vm.sh tests/integration.sh ipv6                                         # IPv6 in a VM
KERNEL_DIR=... tests/vm.sh tests/integration.sh wireguard                                    # and WG_DRIVER=userspace
KERNEL_DIR=... PREPARE=tests/package-prepare.sh tests/vm.sh --systemd tests/package.sh       # installed package
tests/release-scripts.sh                      # release.sh and the release notes
scripts/fuzz.sh 30                            # each fuzz target for 30 s; fuzz/fuzz_targets
```

Integration tests need the release binaries and the engine, plus `openvpn`, `iproute2`, `nftables`, `iperf3`, `dnsutils` and `jq`. Each
group runs in private namespaces and never touches the host's network. If the kernel lacks IPv6 or WireGuard, use
`tests/vm.sh`; it boots a stock kernel in about 5 s (see its header). Engine build packages: `cmake ninja-build g++
libasio-dev libssl-dev liblz4-dev libxxhash-dev libjsoncpp-dev`. `rust-toolchain.toml` pins the compiler; `Cargo.toml`
names the oldest that must work. `scripts/fetch-test-kernel.sh` gets a kernel for `tests/vm.sh`.

`scripts/ci.sh` runs the Linux part of CI locally, `scripts/ci.sh quick` without packaging and end-to-end tests. Security
checks alone: `scripts/security-scan.sh`, after a build also `scripts/security-scan.sh binaries clang auditable`, and
`sbom` after packaging. CI uses only free and
open-source tools: no paid services, no CodeQL, no attestations. A finding is fixed; if it truly does not apply, the exception goes next to the code
with its reason. A scanner that covered nothing must fail, never pass.

## Rules that must hold

- **Journal before change.** Every route, DNS or interface change goes through `core-net::NetManager`, which saves the
  journal first. Nothing else may alter the system. Undo must be harmless if the change never happened.
- **Profiles are hostile input.** They come from unprivileged users and reach a root process. `.ovpn` files are parsed and
  re-rendered from the allowlist in `protocol/src/profile.rs`; never pass on original text. A directive that can name a file,
  load code or run a command must not be added. WireGuard `PreUp`/`PostUp`-style hooks are never run.
- **Secrets stay out of logs, `Debug`, errors, IPC replies and exports.** Wrap them in `protocol::Secret`.
- **Fail closed.** Only Pause and Disconnect open direct access. A lost connection keeps the tunnel's routes; a session that
  ends by itself leaves the state Blocked. Every tunnel route has an `Unreachable` one behind it, and a packet filter
  (nftables table `inet vpnsuite`, Windows filters) holds what routes cannot. Connecting again from Blocked stays
  blocked.
- **What a server or profile can influence is hostile**, also as text: pass it through `protocol::printable` before anybody
  reads it, limit its size, and never search it for facts.
- **Pause never ends the session** and never causes another sign-in.
- **Helpers run without privileges** and give them up before they read any input.
- **The daemon runs on one thread.** The engine is killed when the thread that spawned it ends.
- **Only delete our own routes**: metric 57 or 58, protocol 157 (Windows: protocol NETMGMT, and firewall
  filters of our provider).

## Conventions

- `engine/` is a package of its own (`ovpn-engine`, MPL-2.0). It must not depend on, inherit from or mention the rest
  of the workspace. Never publish it, or anything else, to crates.io without the owner's explicit approval of the name.
- Everything else is GPL-3.0-only with the permission in `LICENSE-EXCEPTION.md`. Do not add dependencies that conflict with
  it, and never change `LICENSE` itself.
- OpenVPN means OpenVPN 3 Core, on every platform. Do not add OpenVPN 2.x to the product; it is only the test server.
- Backends report events; only the controller decides. OS-specific code stays behind `core_net::Backend`.
- UI: colors only in `gui/ui/theme.slint`, state only through the `AppState` global, no blocking calls on the UI thread. A
  status is never shown by color alone. Logs use `ListView`.
- A bug found by hand gets a test: a unit test where possible, otherwise a check in `tests/integration.sh`. Never weaken a
  check to make it pass.
- Say what was not tested. Windows code that only compiles is "built", not "done".
- No OpenVPN or WireGuard logos. Keep the trademark notices.
- Releases: `docs/RELEASING.md`. `main` only changes through pull requests. A change that users notice gets a line under
  Unreleased in `CHANGELOG.md`.
- GitHub actions are pinned by commit, downloads by SHA-256. CI runs with `VPNSUITE_STRICT=1`: a skipped check fails.
