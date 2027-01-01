# Contributing

Report a vulnerability as [SECURITY.md](SECURITY.md) says, not in a public issue. The plan, its status and the reasons
behind decisions are in [docs/PLAN.md](docs/PLAN.md).

## Layout

| Path | |
| :--- | :--- |
| `crates/daemon` | The privileged service; only it decides what happens |
| `crates/core-net` | Routes, DNS and the packet filter, with the journal |
| `crates/backend*` | The VPN protocols |
| `crates/protocol` | Profiles and the messages between daemon, app and command line |
| `crates/cli`, `crates/gui` | `vpnctl` and the app |
| `engine/` | The helper around OpenVPN 3 Core: a package of its own, MPL-2.0 |
| `fuzz/` | Fuzz targets, with a lock file of their own |

## Build

The Rust version is pinned in `rust-toolchain.toml`. On Ubuntu 24.04:

```bash
sudo apt-get install libfontconfig1-dev libxkbcommon-dev pkg-config \
    cmake ninja-build g++ libasio-dev libssl-dev liblz4-dev libxxhash-dev libjsoncpp-dev
scripts/fetch-openvpn3-core.sh    # once: the pinned OpenVPN 3 Core
cmake -S engine -B engine/build/engine -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build engine/build/engine
cargo build --release
```

## Test

Before a pull request (the Windows line needs `rustup target add x86_64-pc-windows-gnu` once):

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings    # Windows: compiles only
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items
cargo test --workspace
scripts/security-scan.sh
```

`scripts/ci.sh quick` runs most of this; `scripts/ci.sh` also packages and runs the end-to-end tests.

- **End to end:** `tests/integration.sh` (root, after the release build; also needs `openvpn`, `wireguard-tools`,
  `iproute2`, `nftables`, `iperf3`, `dnsutils` and `jq`). Each group runs in private network namespaces and does not touch
  the computer's network. Name groups to run only those, e.g. `tests/integration.sh network`. Where the kernel lacks
  IPv6 or WireGuard, use `tests/vm.sh`.
- **Leaks:** the group `leaks` judges captured packets against an allow list per change of state
  (`tests/lab/leaks.sh`). A new state, or a new way out of one, gets a step there. Reboot and suspend are stand-ins: no
  test really restarts or suspends a computer.
- **Soak:** `tests/soak.sh [SECONDS]` (root, the same build, `nftables` too) repeats connect, pause, lost server,
  changed network and disconnect, and fails on a leak or on growth. The weekly watch runs it for 20 minutes.
- **Windows end to end:** `tests/windows-e2e.ps1`, run by the job "Windows end to end" of CI, nightlies and releases. It installs the package,
  connects to OpenVPN and WireGuard servers in a QEMU machine built by `tests/windows-e2e/build-server.sh`, and checks
  traffic, name lookups, filter rules and their removal. It changes the computer's network: run it only on a machine
  that may be thrown away.
- **Coverage:** `scripts/coverage.sh` fails below the floors in `scripts/coverage-floors.txt`.
- **Fuzzing:** `scripts/fuzz.sh 30`.
- **Dependencies:** after changing one in a manifest, run `scripts/update-locks.sh`, which updates both lock files.

## What must stay true

- **Journal before change.** Every route, DNS or interface change goes through `core-net::NetManager`, which saves the
  journal first. Undoing a change that never happened must be harmless.
- **Fail closed.** Only Pause and Disconnect open direct access. A lost connection keeps traffic held.
- **Pause never ends the session** and never causes another sign-in.
- **Profiles and servers are hostile.** Profiles are parsed and rebuilt from an allowlist; no directive may name a file,
  load code or run a command. Text from a server or profile is cleaned with `protocol::printable` and limited in size.
- **Secrets stay out of logs, errors, IPC replies and exports.** Wrap them in `protocol::Secret`.
- **Only our own routes are deleted**, and helpers give up their privileges before they read input.
- **The daemon runs on one thread:** the engine is killed when the thread that started it ends.
- **No panics in the privileged parts.** In the daemon, `core-net` and the backends, clippy rejects `unwrap`, `panic!`,
  `todo!` and `dbg!` outside tests; return an error.
- **OpenVPN means OpenVPN 3 Core.** OpenVPN 2.x is only the test server.
- **`engine/` knows nothing about the rest** of the workspace.

## Changes

- A bug gets a test. Never weaken a check or the leak protection to make a test pass.
- A change that users notice gets a line under Unreleased in [CHANGELOG.md](CHANGELOG.md).
- Say in the pull request what was not tested. Windows code that only compiles is "built", not "done".
- `main` changes only through pull requests. CI uses only free and open-source tools; actions are pinned by commit and
  downloads by SHA-256.
- Do not add dependencies that conflict with GPL-3.0-only and [LICENSE-EXCEPTION.md](LICENSE-EXCEPTION.md).
