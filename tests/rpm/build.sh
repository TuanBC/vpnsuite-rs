#!/usr/bin/env bash
# Runs in the container of tests/rpm/Dockerfile, in the repository: builds the .rpm
# with its bill of materials and checksums into dist/release.
#
#   tests/rpm/build.sh [nightly]
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
# Build in a copy inside the container: this one runs as root, and in the checkout it
# would leave files that its user cannot remove, and build directories that only
# fit this system.
checkout="$PWD"
work=/build/vpnsuite
mkdir -p "$work"
tar -C "$checkout" --exclude=./target --exclude=./fuzz/target --exclude=./dist --exclude=./engine/build -cf - . |
    tar -C "$work" --no-same-owner -xf -
cd "$work"
command -v cargo >/dev/null || rustup-init -y --profile minimal --default-toolchain none
# shellcheck disable=SC1091 # written by rustup
source "${CARGO_HOME:-$HOME/.cargo}/env"
rustup toolchain install
scripts/fetch-openvpn3-core.sh
scripts/security-scan.sh trivy
scripts/package.sh "$@"
# For the tests of tests/rpm/installed.sh, which run against the installed package.
mkdir -p dist/rpm-test/examples
cp "${CARGO_TARGET_DIR:-target}/release/examples/connect" dist/rpm-test/examples/
# Back into the checkout, owned by whom it belongs to.
mkdir -p "$checkout/dist"
cp -r dist/release dist/rpm-test "$checkout/dist/"
chown -R --reference="$checkout" "$checkout/dist"
