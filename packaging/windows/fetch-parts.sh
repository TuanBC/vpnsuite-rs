#!/usr/bin/env bash
# Download OpenVPN and wireguard.dll for the Windows installer into DIR (default:
# dist/windows-parts) and check them against packaging/windows/hashes.iss.
# Neither may be committed: they come under their own licences, see docs/PLAN.md.
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
dir="${1:-$here/../../dist/windows-parts}"
value() { sed -n "s/^#define $1 \"\(.*\)\"\r\?$/\1/p" "$here/hashes.iss"; }
openvpn="$(value OpenVpnVersion)"
wireguard="$(value WireGuardVersion)"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fetch() { curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 -o "$work/$1" "$2"; }
check() { echo "$2  $work/$1" | sha256sum -c - >/dev/null || { echo "$1: wrong SHA-256" >&2; exit 1; }; }

fetch openvpn.msi "https://build.openvpn.net/downloads/releases/OpenVPN-$openvpn-I001-amd64.msi"
check openvpn.msi "$(value OpenVpnSha256)"
fetch wireguard-nt.zip "https://download.wireguard.com/wireguard-nt/wireguard-nt-$wireguard.zip"
unzip -qp "$work/wireguard-nt.zip" wireguard-nt/bin/amd64/wireguard.dll >"$work/wireguard.dll"
unzip -qp "$work/wireguard-nt.zip" wireguard-nt/LICENSE.txt >"$work/wireguard-LICENSE.txt"
check wireguard.dll "$(value WireGuardSha256)"

mkdir -p "$dir"
cp "$work"/{openvpn.msi,wireguard.dll,wireguard-LICENSE.txt} "$dir/"
echo "OpenVPN $openvpn and WireGuardNT $wireguard are in $dir"
