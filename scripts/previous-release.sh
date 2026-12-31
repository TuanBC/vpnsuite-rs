#!/usr/bin/env bash
# Download files of the newest published release that has them, and check them
# against that release's SHA256SUMS files.
#
#   scripts/previous-release.sh [--nightly] DIR PATTERN...
#
# A release counts before a pre-release; --nightly looks at nightlies only. With no
# release to take from, DIR stays empty. Needs gh, jq and a token.
set -euo pipefail

fail() {
    echo "error: $*" >&2
    exit 1
}
nightly=false
[[ "${1:-}" == --nightly ]] && nightly=true && shift
(($# >= 2)) || fail "usage: scripts/previous-release.sh [--nightly] DIR PATTERN..."
dir="$1"
shift
mkdir -p "$dir"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

gh api "repos/{owner}/{repo}/releases?per_page=100" >"$work/releases.json" || fail "cannot list the releases"
# Tag, asset number and asset name, the newest release first.
jq -r --argjson nightly "$nightly" '
    map(select((.draft | not) and (($nightly | not) or (.tag_name | startswith("nightly-")))))
    | sort_by([(.prerelease | not), .published_at]) | reverse
    | .[] | .tag_name as $tag | .assets[] | "\($tag)\t\(.id)\t\(.name)"' "$work/releases.json" |
    tr -d '\r' >"$work/assets"

matches() { # NAME: whether one of the patterns takes it
    local pattern
    for pattern in "${patterns[@]}"; do
        # shellcheck disable=SC2053 # a pattern is meant to match as a glob
        [[ "$1" == $pattern ]] && return 0
    done
    return 1
}
asset() { # ID FILE
    gh api -H 'Accept: application/octet-stream' "repos/{owner}/{repo}/releases/assets/$1" >"$2"
}

patterns=("$@")
tag=""
while IFS=$'\t' read -r release _ name; do
    matches "$name" && tag="$release" && break
done <"$work/assets"
if [[ -z "$tag" ]]; then
    echo "no published release has ${patterns[*]}"
    exit 0
fi

files=()
while IFS=$'\t' read -r release id name; do
    [[ "$release" == "$tag" && "$name" != */* ]] || continue
    if [[ "$name" == SHA256SUMS* ]]; then
        asset "$id" "$work/$name"
    elif matches "$name"; then
        asset "$id" "$dir/$name"
        files+=("$dir/$name")
    fi
done <"$work/assets"
for file in "${files[@]}"; do
    # By hash, not by name: GitHub renames files with a "~".
    hash="$(sha256sum <"$file" | cut -d' ' -f1)"
    cat "$work"/SHA256SUMS* | grep -q "^$hash " || fail "${file##*/} is not in the checksums of $tag"
    echo "$file from $tag"
done
