#!/usr/bin/env bash
# Runs in the container of tests/rpm/Dockerfile, in the repository: builds the .rpm
# with its bill of materials and checksums into dist/release.
#
#   tests/rpm/build.sh [nightly]
#
# The engine is also left in dist/rpm-engine, and with ENGINE_REUSE=1 taken from
# there.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
# Build in a copy inside the container: this one runs as root, and in the checkout it
# would leave files that its user cannot remove, and build directories that only
# fit this system. -m gives the copies the time of now: cargo compares times, and a
# build directory kept from before (RPM_CARGO_CACHE) must be older than every source.
checkout="$PWD"
work=/build/vpnsuite
mkdir -p "$work"
tar -C "$checkout" --exclude=./target --exclude=./fuzz/target --exclude=./dist --exclude=./engine/build -cf - . |
    tar -C "$work" --no-same-owner -m -xf -
cd "$work"
command -v cargo >/dev/null || rustup-init -y --profile minimal --default-toolchain none
# shellcheck disable=SC1091 # written by rustup
source "${CARGO_HOME:-$HOME/.cargo}/env"
rustup toolchain install
scripts/fetch-openvpn3-core.sh
scripts/security-scan.sh trivy
engine=engine/build/engine/ovpn3-engine
if [[ "${ENGINE_REUSE:-}" == 1 ]]; then
    install -D -m 755 "$checkout/dist/rpm-engine/ovpn3-engine" "$engine" # fails if there is none
fi
scripts/package.sh "$@"
# For the tests of tests/rpm/installed.sh, which run against the installed package.
mkdir -p dist/rpm-test/examples
cp "${CARGO_TARGET_DIR:-target}/release/examples/connect" dist/rpm-test/examples/
# Back into the checkout, owned by whom it belongs to.
mkdir -p "$checkout/dist"
cp -r dist/release dist/rpm-test "$checkout/dist/"
install -D -m 755 "$engine" "$checkout/dist/rpm-engine/ovpn3-engine"
chown -R --reference="$checkout" "$checkout/dist"
