#!/usr/bin/env bash
# The whole CI on this computer: free, and without GitHub.
#
#   scripts/ci.sh quick    formatting, lints, unit tests, security scans
#   scripts/ci.sh          also the package and the end-to-end tests (asks for sudo)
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

step cargo fmt --all -- --check
step cargo clippy --locked --workspace --all-targets -- -D warnings
step cargo test --locked --workspace
step tests/release-scripts.sh
if rustup target list --installed | grep -qx x86_64-pc-windows-gnu; then
    step cargo clippy --locked --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
else
    echo "The Windows code was not checked: rustup target add x86_64-pc-windows-gnu"
fi
step scripts/security-scan.sh
if [[ "${1:-}" != quick ]]; then
    step scripts/fetch-openvpn3-core.sh
    step scripts/package.sh
    step scripts/security-scan.sh binaries clang auditable sbom
    if command -v lintian >/dev/null; then
        step lintian --fail-on error dist/release/*.deb
    fi
    step sudo tests/integration.sh
    if command -v wine x86_64-w64-mingw32-g++-posix >/dev/null; then
        step scripts/build-engine-windows.sh
        step sudo tests/windows-engine/run.sh
    fi
fi
echo
echo "Everything passed."
