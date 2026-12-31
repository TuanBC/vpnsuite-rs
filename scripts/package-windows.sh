#!/usr/bin/env bash
# Build the Windows installer and the portable ZIP on Linux, into dist/release-windows.
#
#   scripts/package-windows.sh [nightly]
#
# Needs what scripts/build-engine-windows.sh needs, the Rust target
# x86_64-pc-windows-gnu, and Wine (wine32 as well) with xvfb-run for the
# installer's compiler.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

INNO=https://github.com/jrsoftware/issrc/releases/download/is-6_7_4/innosetup-6.7.4.exe
INNO_SHA256=a549929319f9120716677c685535ca4671e4b937b5fdc87e2585f32d8eb30e8c

VPNSUITE_VERSION="$(scripts/version.sh "$@")"
export VPNSUITE_VERSION # compiled into the programs
target=x86_64-pc-windows-gnu
programs="target/$target/release"
out="$PWD/dist/release-windows"
rm -rf "$out"
mkdir -p "$out"

scripts/build-engine-windows.sh
packaging/windows/fetch-parts.sh
cargo build --locked --release --target "$target" -p vpn-daemon -p vpnctl -p vpn-gui

# Only libraries that every Windows has. Anything else would fail to start there.
for program in "$programs"/{vpn-daemon,vpnctl,vpn-gui}.exe engine/build/windows/ovpn3-engine.exe; do
    libraries="$(x86_64-w64-mingw32-objdump -p "$program" | sed -n 's/.*DLL Name: //p')"
    [[ -n "$libraries" ]]
    if grep -iE '^(lib|zlib|.*(gcc|stdc|pthread|ssl|crypto|lz4|json))' <<<"$libraries" | grep -viE '^(crypt32|bcrypt|ncrypt)'; then
        echo "$program needs a library that Windows does not have" >&2
        exit 1
    fi
done

name="vpnsuite-${VPNSUITE_VERSION//\~/-}"
staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT

portable="$staging/$name-portable"
mkdir "$portable"
cp "$programs"/{vpn-daemon,vpnctl,vpn-gui}.exe engine/build/windows/ovpn3-engine.exe "$portable"
cp dist/windows-parts/* packaging/windows/portable/* "$portable"
cp LICENSE "$portable/LICENSE.txt"
cp LICENSE-EXCEPTION.md "$portable/LICENSE-EXCEPTION.txt"
cp engine/LICENSE "$portable/ovpn3-engine-LICENSE.txt"
(cd "$staging" && zip -qr "$out/$name-portable.zip" "$name-portable")

curl -fsSL --proto '=https' --retry 3 -o "$staging/inno.exe" "$INNO"
echo "$INNO_SHA256  $staging/inno.exe" | sha256sum -c --quiet
# A clean environment: very long variables crash Wine.
clean=(env -i "PATH=$PATH" "HOME=$staging" "WINEPREFIX=$staging/wine" WINEDEBUG=-all "WINEDLLOVERRIDES=mscoree,mshtml=")
wine_run() { "${clean[@]}" xvfb-run -a wine "$@"; }
windows_path() { "${clean[@]}" wine winepath -w "$1" 2>/dev/null | tr -d '\r'; }
wine_run "$staging/inno.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER '/DIR=C:\inno'
wine_run 'C:\inno\ISCC.exe' /Q "/DVersion=${VPNSUITE_VERSION//\~/-}" "/DBinDir=${programs//\//\\}" \
    "/O$(windows_path "$out")" "$(windows_path "$PWD/packaging/windows/vpnsuite.iss")"
"${clean[@]}" wineserver -k || true
[[ -s "$out/$name-setup.exe" ]]

(cd "$out" && sha256sum -- * >SHA256SUMS-windows)
ls -l "$out"
