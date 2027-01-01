#!/usr/bin/env bash
# Write the third-party notices that go into a package: the licences of what is
# compiled into the programs, and where to get the source of OpenVPN 3 Core.
#
#   scripts/notices.sh OUT linux
#   scripts/notices.sh OUT windows VCPKG_SHARE     (vcpkg_installed/TRIPLET/share)
#
# Needs the engine sources (scripts/fetch-openvpn3-core.sh).
set -euo pipefail
here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

fail() {
    echo "error: $*" >&2
    exit 1
}
(($# >= 2)) || fail "usage: scripts/notices.sh OUT linux|windows [VCPKG_SHARE]"
out="$1" system="$2"
[[ "$out" == /* ]] || out="$PWD/$out"
share="${3:-}"
[[ -z "$share" || "$share" == /* ]] || share="$PWD/$share"
cd -- "$here/.."

case "$system" in
    linux) target="$(rustc -vV | sed -n 's/^host: //p')" ;; # the .deb is built where it runs
    windows) target=x86_64-pc-windows-msvc ;;
    *) fail "unknown system: $system" ;;
esac

scripts/build-tools.sh
core="engine/third_party/openvpn3-core"
[[ -f "$core/LICENSE.md" ]] || fail "run scripts/fetch-openvpn3-core.sh first"
core_tag="$(sed -n 's|^readonly CORE_TAG="\(.*\)"|\1|p' scripts/fetch-openvpn3-core.sh)"
core_commit="$(sed -n 's|^readonly CORE_COMMIT="\(.*\)"|\1|p' scripts/fetch-openvpn3-core.sh)"
[[ -n "$core_tag" && -n "$core_commit" ]] || fail "cannot read the version of OpenVPN 3 Core"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# All crates first, so that the licences are read from local files only.
cargo fetch --locked --quiet
target/tools/cargo-about generate --frozen --fail --workspace -c packaging/notices/about.toml \
    --target "$target" -o "$work/rust.txt" packaging/notices/rust.hbs
grep -q '^Used by:' "$work/rust.txt" || fail "no Rust licences found"

section() { printf '\n================================================================================\n%s\n\n' "$1"; }
file() { # PATH
    [[ -s "$1" ]] || fail "missing licence file: $1"
    cat "$1"
}

{
    cat <<HEADER
VPN Suite: third-party notices

VPN Suite itself is GPL-3.0-only, with the permission in LICENSE-EXCEPTION.md. Its
source is the tag of this version in the repository that released it.

This file lists what is compiled into its programs, with the licences.
HEADER

    section "OpenVPN 3 Core ${core_tag#release/}, in ovpn3-engine"
    cat <<SOURCE
Unmodified. Used under the Mozilla Public License 2.0. Its source code is at
https://github.com/OpenVPN/openvpn3/archive/$core_commit.tar.gz
(tag $core_tag of https://github.com/OpenVPN/openvpn3).

SOURCE
    file "$core/LICENSE.md"
    echo
    file "$core/LICENSES/MPL-2.0.txt"

    if [[ "$system" == linux ]]; then
        # Header-only libraries end up in the engine. The others it uses are
        # packages of the system, which ship their own licences.
        if command -v dpkg-query >/dev/null; then
            for package in libasio-dev libxxhash-dev; do
                section "$package $(dpkg-query -W -f='${Version}' "$package"), in ovpn3-engine"
                file "/usr/share/doc/$package/copyright"
            done
        else # Fedora
            for package in asio-devel xxhash-devel; do
                section "$package $(rpm -q --qf '%{VERSION}' "$package"), in ovpn3-engine"
                # The licence files of a header package come with it, or with its library.
                licences="$(rpm -qL "$package")"
                [[ -n "$licences" ]] || licences="$(rpm -qL "${package%-devel}-libs" 2>/dev/null || true)"
                [[ -n "$licences" ]] || fail "$package has no licence file"
                while read -r licence; do file "$licence"; done <<<"$licences"
            done
        fi
    else
        [[ -d "$share" ]] || fail "give the share folder of vcpkg"
        for port in $(jq -r '.dependencies[] | select(type == "string")' engine/vcpkg.json | tr -d '\r'); do
            section "$port, in ovpn3-engine"
            file "$share/$port/copyright"
        done
    fi

    section "Rust standard library, in all programs written in Rust"
    cat <<'STD'
Copyright (c) The Rust Project Contributors. MIT or Apache-2.0, at your choice;
see https://github.com/rust-lang/rust. Both texts appear below.
STD

    section "Rust libraries"
    cat "$work/rust.txt"
} >"$work/notices.txt"
cp "$work/notices.txt" "$out"
echo "$out: $(wc -l <"$out") lines"
