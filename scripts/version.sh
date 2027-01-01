#!/usr/bin/env bash
# Print the package version.
#
#   scripts/version.sh             the version in Cargo.toml
#   scripts/version.sh nightly     that version marked with today's date and commit
#
# Debian sorts "~" before and "+" after the plain version. A nightly therefore
# sits below the release it leads up to, or above the release it follows, and
# apt always upgrades in the right direction.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || {
    echo "unexpected version \"$version\" in Cargo.toml" >&2
    exit 1
}
debian="${version/-/\~}"
case "${1:-}" in
    "") echo "$debian" ;;
    nightly)
        mark='~'
        git rev-parse -q --verify "refs/tags/v$version" >/dev/null && mark='+'
        # SOURCE_DATE_EPOCH lets a build of this nightly be repeated later.
        echo "$debian${mark}nightly$(date -u ${SOURCE_DATE_EPOCH:+-d "@$SOURCE_DATE_EPOCH"} +%Y%m%d).$(git rev-parse --short=7 HEAD)"
        ;;
    *)
        sed -n '2,5p' "$0"
        exit 2
        ;;
esac
