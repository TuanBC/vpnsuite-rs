#!/usr/bin/env bash
# Build the Windows installer and the portable ZIP, into dist/release-windows.
#
#   scripts/package-windows.sh [nightly]
#
# Runs in Git Bash on Windows, after the engine was built as in
# .github/workflows/package.yml. INNO_SETUP_DIR is where Inno Setup 6 is installed.
# Besides the two files, dist/release-windows gets their bill of materials (SBOM).
#
# Not on Linux: programs that were cross-compiled there with MinGW ran under Wine, but
# crashed at the start on a real Windows.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

VPNSUITE_VERSION="$(scripts/version.sh "$@")"
export VPNSUITE_VERSION # compiled into the programs
target=x86_64-pc-windows-msvc
programs="target/$target/release"
engine=engine/build/windows/Release/ovpn3-engine.exe
vcpkg_share=engine/build/windows/vcpkg_installed/x64-windows-engine/share
version="${VPNSUITE_VERSION//\~/-}"
name="vpnsuite-$version"
out=dist/release-windows
rm -rf "$out"
mkdir -p "$out"

[[ -s "$engine" ]] || { echo "build $engine first" >&2; exit 1; }
packaging/windows/fetch-parts.sh
scripts/build-tools.sh
export PATH="$PWD/target/tools:$PATH"
cargo auditable build --locked --release --target "$target" -p vpn-daemon -p vpnctl -p vpn-gui
scripts/notices.sh dist/windows-parts/THIRD-PARTY-NOTICES.txt windows "$vcpkg_share"

# Only libraries that every Windows has. The machine that builds has more, so there
# the programs would start all the same.
for program in "$programs"/{vpn-daemon,vpnctl,vpn-gui}.exe "$engine"; do
    libraries="$(objdump -p "$program" | sed -n 's/.*DLL Name: //p')"
    [[ -n "$libraries" ]] || { echo "cannot read what $program needs" >&2; exit 1; }
    if grep -iE '^(vcruntime|msvcp|concrt|ucrtbased|lib|zlib)' <<<"$libraries"; then
        echo "$program needs a library that not every Windows has" >&2
        exit 1
    fi
done

# The hardening of .cargo/config.toml and engine/CMakeLists.txt.
python scripts/check-pe.py "$programs"/{vpn-daemon,vpnctl,vpn-gui}.exe "$engine"

portable="$out/$name-portable"
mkdir "$portable"
cp "$programs"/{vpn-daemon,vpnctl,vpn-gui}.exe "$engine" "$portable"
cp dist/windows-parts/* packaging/windows/portable/* "$portable" # the notices among them
cp LICENSE "$portable/LICENSE.txt"
cp LICENSE-EXCEPTION.md "$portable/LICENSE-EXCEPTION.txt"
cp engine/LICENSE "$portable/ovpn3-engine-LICENSE.txt"
# Windows' own tar, which can write ZIP files.
(cd "$out" && "$(cygpath "$SYSTEMROOT")/System32/tar.exe" -a -cf "$name-portable.zip" "$name-portable")
rm -rf "$portable"

MSYS_NO_PATHCONV=1 "$INNO_SETUP_DIR/ISCC.exe" /Q "/DVersion=$version" "/DEngine=${engine//\//\\}" \
    "/O${out//\//\\}" packaging/windows/vpnsuite.iss
[[ -s "$out/$name-setup.exe" ]]

scripts/sbom-windows.sh "$VPNSUITE_VERSION" "$vcpkg_share" >"$out/$name-windows.cdx.json"

(cd "$out" && sha256sum -- * >SHA256SUMS-windows)
ls -l "$out"
