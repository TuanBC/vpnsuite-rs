#!/usr/bin/env bash
# Runs in the container of tests/rpm/Dockerfile, in the repository: builds the .rpm
# with its bill of materials and checksums into dist/release.
#
#   tests/rpm/build.sh [nightly]
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
git config --global --add safe.directory "$PWD" # the files belong to the user outside
command -v cargo >/dev/null || rustup-init -y --profile minimal --default-toolchain none
# shellcheck disable=SC1091 # written by rustup
source "${CARGO_HOME:-$HOME/.cargo}/env"
rustup toolchain install
scripts/fetch-openvpn3-core.sh
scripts/security-scan.sh trivy
# A directory that a build on another system used would not fit this one.
rm -rf engine/build/engine
scripts/package.sh "$@"
# For the tests of tests/rpm/installed.sh, which run against the installed package.
mkdir -p dist/rpm-test/examples
cp "${CARGO_TARGET_DIR:-target}/release/examples/connect" dist/rpm-test/examples/
