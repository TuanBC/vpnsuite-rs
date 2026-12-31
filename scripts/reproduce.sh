#!/usr/bin/env bash
# Are the builds reproducible? Build the release files of the last commit twice, in
# two places with different paths, and compare them byte for byte. Needs what
# scripts/package.sh needs, and about 7 GB of disk.
#
#   scripts/reproduce.sh [WORKDIR]     WORKDIR is kept for a look at the differences
#
# This shows that the same machine gives the same files. Another machine also needs
# the same compiler and system packages: see docs/RELEASING.md.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
root="$PWD"

fail() {
    echo "error: $*" >&2
    exit 1
}
if (($#)); then
    work="$1"
    mkdir -p "$work"
    work="$(cd -- "$work" && pwd)"
else
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
fi
[[ -x target/tools/trivy ]] || scripts/security-scan.sh trivy

commit="$(git rev-parse HEAD)" # once: both builds are of the same commit
copies=("$work/a" "$work/another-place")
for copy in "${copies[@]}"; do
    rm -rf "$copy"
    git clone --quiet --no-checkout "$root" "$copy"
    git -C "$copy" checkout --quiet "$commit"
    mkdir -p "$copy/target" "$copy/engine/third_party"
    cp -a target/tools "$copy/target/"
    # Saves a download; the script checks that it is the pinned commit.
    [[ ! -d engine/third_party/openvpn3-core ]] ||
        cp -a engine/third_party/openvpn3-core "$copy/engine/third_party/"
    echo "== building in $copy"
    (cd "$copy" && unset CARGO_TARGET_DIR && scripts/fetch-openvpn3-core.sh && scripts/package.sh)
    # The second build needs the room.
    rm -rf "$copy/target/release"
done

first="${copies[0]}/dist/release"
second="${copies[1]}/dist/release"
if diff <(cd "$first" && ls) <(cd "$second" && ls) && diff -rq "$first" "$second"; then
    echo "Reproducible:"
    cat "$first"/SHA256SUMS*
    exit 0
fi
# Say which files inside a package differ.
for package in "$first"/*.deb; do
    [[ -f "$package" ]] || continue
    dpkg-deb -R "$package" "$work/a.unpacked"
    dpkg-deb -R "$second/${package##*/}" "$work/b.unpacked"
    diff -rq "$work/a.unpacked" "$work/b.unpacked" || true
done
fail "the two builds differ"
