#!/usr/bin/env bash
# Download wintun.dll and wireguard.dll for the Windows installer into DIR (default:
# dist/windows-parts) and check them against packaging/windows/hashes.iss.
# Neither may be committed: they come under their own licences, see docs/PLAN.md.
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
dir="${1:-$here/../../dist/windows-parts}"
value() { sed -n "s/^#define $1 \"\(.*\)\"\r\?$/\1/p" "$here/hashes.iss"; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fetch() { curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 -o "$work/$1" "$2"; }
check() { echo "$2  $work/$1" | sha256sum -c - >/dev/null || { echo "$1: wrong SHA-256" >&2; exit 1; }; }

unpack() { # ZIP PATTERN: to standard output
    if command -v unzip >/dev/null; then
        unzip -qp "$1" "$2"
    else # Git for Windows has no unzip, but Windows has a tar that reads ZIP files
        "$(cygpath "$SYSTEMROOT")/System32/tar.exe" -xOf "$(cygpath -w "$1")" "$2"
    fi
}

part() { # NAME VERSION SHA256 URL
    fetch "$1.zip" "$4"
    unpack "$work/$1.zip" "*/bin/amd64/$1.dll" >"$work/$1.dll"
    unpack "$work/$1.zip" "*/LICENSE.txt" >"$work/$1-LICENSE.txt"
    check "$1.dll" "$3"
    mkdir -p "$dir"
    cp "$work/$1.dll" "$work/$1-LICENSE.txt" "$dir/"
    echo "$1.dll $2 is in $dir"
}
version="$(value WintunVersion)"
part wintun "$version" "$(value WintunSha256)" "https://www.wintun.net/builds/wintun-$version.zip"
version="$(value WireGuardVersion)"
part wireguard "$version" "$(value WireGuardSha256)" "https://download.wireguard.com/wireguard-nt/wireguard-nt-$version.zip"
