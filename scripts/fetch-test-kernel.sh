#!/usr/bin/env bash
# Unpack Ubuntu's generic kernel and its modules into DIR, for tests/vm.sh:
#
#   scripts/fetch-test-kernel.sh DIR
#   KERNEL_DIR=DIR tests/vm.sh ...
#
# The kernel of the host may not be readable, or may lack 9p for the machine. apt
# checks the packages against the signed index of the archive.
set -euo pipefail
(($# == 1)) || { echo "usage: scripts/fetch-test-kernel.sh DIR" >&2; exit 2; }
mkdir -p "$1"
dir="$(cd -- "$1" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

version="$(apt-cache depends linux-image-generic |
    sed -n 's/^ *Depends: linux-image-\([0-9][^ ]*-generic\)$/\1/p' | head -1)"
[[ -n "$version" ]] || { echo "error: apt knows no generic kernel; run apt-get update" >&2; exit 1; }
(cd "$work" && apt-get download -q "linux-image-$version" "linux-modules-$version")
for package in "$work"/*.deb; do
    dpkg-deb -x "$package" "$dir"
done
echo "kernel $version is in $dir"
