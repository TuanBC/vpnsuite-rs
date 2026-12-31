#!/usr/bin/env bash
# The bill of materials (CycloneDX) of the Windows files, on standard output:
# the Rust crates in the programs, the C libraries linked into the engine, as
# vcpkg built them, OpenVPN 3 Core and the two drivers' libraries.
#
#   scripts/sbom-windows.sh VERSION VCPKG_SHARE     (vcpkg_installed/TRIPLET/share)
#
# Works on any system: it only reads Cargo.lock and the files of the build.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

fail() {
    echo "error: $*" >&2
    exit 1
}
(($# == 2)) || fail "usage: scripts/sbom-windows.sh VERSION VCPKG_SHARE"
version="$1" share="$2"
[[ -d "$share" ]] || fail "no such folder: $share"

define() { sed -n "s/^#define $1 \"\(.*\)\"\r\?$/\1/p" packaging/windows/hashes.iss; }
core="$(sed -n 's|^readonly CORE_TAG="release/\(.*\)"|\1|p' scripts/fetch-openvpn3-core.sh)"
[[ -n "$core" ]] || fail "cannot read the version of OpenVPN 3 Core"

# NAME VERSION CPE-VENDOR:PRODUCT (or "-") LICENCE
component() {
    jq -nc --arg name "$1" --arg version "$2" --arg cpe "$3" --arg licence "$4" '
        {type: "library", name: $name, version: $version, "bom-ref": "\($name)@\($version)",
            purl: "pkg:generic/\($name)@\($version)", licenses: [{expression: $licence}]}
        + if $cpe == "-" then {} else {cpe: "cpe:2.3:a:\($cpe):\($version):*:*:*:*:*:*:*"} end'
}

# The version of a library, from what vcpkg wrote when it built it.
vcpkg_version() {
    local file="$share/$1/vcpkg.spdx.json" found
    [[ -s "$file" ]] || fail "missing $file"
    found="$(jq -r '.packages[] | select(.SPDXID == "SPDXRef-port") | .versionInfo' "$file" | tr -d '\r')"
    [[ -n "$found" ]] || fail "no version in $file"
    echo "${found%%#*}" # without the revision of the port
}

rust() {
    # What is linked into the three programs; not build scripts and macros.
    local own
    own="$(cargo metadata --locked --no-deps --format-version 1 | jq -r '.packages[].name' | tr -d '\r')"
    cargo tree --locked --target x86_64-pc-windows-msvc -p vpn-daemon -p vpnctl -p vpn-gui \
        -e normal,no-proc-macro --prefix none -f '{p}|{l}' |
        sed -n 's/^\([^ ]*\) v\([^ |]*\)[^|]*|\([^ ].*\)$/\1|\2|\3/p' | sed 's/ (\*)$//' | sort -u |
        while IFS='|' read -r name crate_version licence; do
            grep -qx -- "$name" <<<"$own" && continue
            jq -nc --arg name "$name" --arg version "$crate_version" --arg licence "${licence//\// OR }" '
                {type: "library", name: $name, version: $version, "bom-ref": "\($name)@\($version)",
                    purl: "pkg:cargo/\($name)@\($version)", licenses: [{expression: $licence}]}'
        done
}

libraries() {
    local port cpe licence
    # Every library of engine/vcpkg.json: a new one must be added here.
    for port in $(jq -r '.dependencies[] | select(type == "string")' engine/vcpkg.json | tr -d '\r'); do
        case "$port" in
            openssl) cpe=openssl:openssl licence=Apache-2.0 ;;
            lz4) cpe=lz4_project:lz4 licence=BSD-2-Clause ;;
            jsoncpp) cpe=jsoncpp_project:jsoncpp licence=MIT ;;
            xxhash) cpe=xxhash_project:xxhash licence=BSD-2-Clause ;;
            asio) cpe=- licence=BSL-1.0 ;;
            tap-windows6) cpe=- licence=MIT ;; # only its header
            *) fail "$port is new: add it to scripts/sbom-windows.sh" ;;
        esac
        component "$port" "$(vcpkg_version "$port")" "$cpe" "$licence"
    done
    # The CVE database files the Core under either name; scanners read both.
    component openvpn3-core "$core" openvpn:openvpn MPL-2.0 |
        jq -c --arg cpe "cpe:2.3:a:openvpn:openvpn_3:$core:*:*:*:*:*:*:*" '.properties = [{name: "syft:cpe23", value: $cpe}]'
    local name value
    for name in Wintun:wintun WireGuard:wireguard-nt; do
        value="$(define "${name%:*}Version")"
        [[ -n "$value" ]] || fail "no version of ${name#*:} in packaging/windows/hashes.iss"
        component "${name#*:}" "$value" - LicenseRef-WireGuard-prebuilt
    done
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
rust >"$work/rust"
(($(wc -l <"$work/rust") > 100)) || fail "the Rust crates were not found"
libraries >"$work/libraries"
jq -s --arg version "$version" '{bomFormat: "CycloneDX", specVersion: "1.6", version: 1,
    metadata: {component: {type: "application", name: "vpnsuite-windows", version: $version, "bom-ref": "vpnsuite-windows"}},
    components: .}' "$work/rust" "$work/libraries"
