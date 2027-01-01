#!/usr/bin/env bash
# What the CI does on Linux, on this computer: free, and without GitHub. Nothing
# for Windows itself is run; at the end it names what else was left out.
#
#   scripts/ci.sh quick    formatting, lints, unit tests, security scans
#   scripts/ci.sh          also the oldest Rust, fuzzing, the package and the
#                          end-to-end tests (asks for sudo)
#
# KERNEL_DIR, as for tests/vm.sh, adds the test of the installed package.
# VPNSUITE_STRICT=0 lets end-to-end checks be skipped that this kernel cannot run.
#
# To run the quick part before every push, and to refuse direct pushes to main:
#   git config core.hooksPath .githooks
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

step() {
    echo
    echo "=== $*"
    "$@"
}

left_out=()
step cargo fmt --all -- --check
step cargo clippy --locked --workspace --all-targets -- -D warnings
step cargo test --locked --workspace
step env RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps --document-private-items
step tests/release-scripts.sh
if rustup target list --installed | grep -qx x86_64-pc-windows-gnu; then
    step cargo clippy --locked --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
else
    left_out+=("the Windows code: rustup target add x86_64-pc-windows-gnu")
fi
step scripts/security-scan.sh
if [[ "${1:-}" != quick && "$(uname -m)" == x86_64 ]]; then
    step scripts/coverage.sh
fi
if [[ "${1:-}" != quick ]]; then
    msrv="$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml)"
    step rustup toolchain install "$msrv" --profile minimal
    step cargo "+$msrv" check --locked --workspace --all-targets
    step scripts/fuzz.sh 30
    step scripts/fetch-openvpn3-core.sh
    step scripts/package.sh
    step scripts/security-scan.sh binaries clang auditable sbom
    if command -v lintian >/dev/null; then
        step lintian --fail-on error dist/release/*.deb
    else
        left_out+=("the check of the package: install lintian")
    fi
    strict="VPNSUITE_STRICT=${VPNSUITE_STRICT:-1}"
    step sudo "$strict" tests/integration.sh
    step sudo "$strict" WG_DRIVER=userspace tests/integration.sh wireguard
    if [[ -n "${KERNEL_DIR:-}" ]]; then
        if gh auth status >/dev/null 2>&1; then
            rm -rf dist/previous
            step scripts/previous-release.sh dist/previous '*_amd64.deb'
        else
            left_out+=("the upgrade from the last release: log in with gh")
        fi
        step sudo "$strict" KERNEL_DIR="$KERNEL_DIR" PREPARE=tests/package-prepare.sh \
            tests/vm.sh --systemd tests/package.sh
    else
        left_out+=("installing, upgrading and removing the package: set KERNEL_DIR, see tests/vm.sh")
    fi
    if command -v wine >/dev/null && command -v x86_64-w64-mingw32-g++-posix >/dev/null; then
        step scripts/build-engine-windows.sh
        step sudo tests/windows-engine/run.sh
    else
        left_out+=("the Windows engine under Wine: install wine and g++-mingw-w64-x86-64-posix")
    fi
    left_out+=("the .deb for ARM: only the CI has such a machine")
    # Last, because it builds into dist/release too: that one is put aside.
    if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
        rm -rf dist/release-ubuntu dist/release-fedora
        mv dist/release dist/release-ubuntu
        step tests/rpm/run.sh
        mv dist/release dist/release-fedora
        mv dist/release-ubuntu dist/release
    else
        left_out+=("the .rpm on Fedora: start Docker")
    fi
fi
echo
if ((${#left_out[@]})); then
    printf 'NOT CHECKED: %s\n' "${left_out[@]}"
fi
echo "Everything that ran passed."
