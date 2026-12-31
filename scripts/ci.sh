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
step scripts/security-scan.sh
if [[ "${1:-}" != quick ]]; then
    step scripts/fetch-openvpn3-core.sh
    step scripts/package.sh
    step scripts/security-scan.sh binaries clang
    step sudo tests/integration.sh
fi
echo
echo "Everything passed."
