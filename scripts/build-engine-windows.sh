#!/usr/bin/env bash
# Cross-compile ovpn3-engine.exe on Linux with MinGW, with its libraries linked in,
# into engine/build/windows. The CI also builds it with MSVC, see engine/vcpkg.json.
#
# Needs scripts/fetch-openvpn3-core.sh, cmake, ninja-build, perl and
# g++-mingw-w64-x86-64-posix. JOBS limits the parallel jobs (default: all cores).
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

core="$PWD/engine/third_party/openvpn3-core"
prefix="$PWD/engine/third_party/windows"
jobs="${JOBS:-$(nproc)}"
github=https://github.com
[[ -d "$core" ]] || { echo "run scripts/fetch-openvpn3-core.sh first" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

toolchain="$PWD/engine/cmake/mingw-w64.cmake"

# Unpack a verified source archive into $work/NAME, unless PREFIX already has it.
source_of() { # NAME VERSION SHA256 URL
    local stamp="$prefix/$1.version"
    [[ "$(cat "$stamp" 2>/dev/null)" == "$2 $3" ]] && return 1
    echo "== $1 $2"
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 -o "$work/$1.tar.gz" "$4"
    echo "$3  $work/$1.tar.gz" | sha256sum -c --quiet
    mkdir -p "$work/$1" "$prefix"
    tar xzf "$work/$1.tar.gz" -C "$work/$1" --strip-components 1
    echo "$2 $3" >"$work/$1.version"
}
finished() { cp "$work/$1.version" "$prefix/$1.version"; }

cmake_install() { # NAME SOURCE-DIR OPTION...
    cmake -S "$work/$1/$2" -B "$work/$1/build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_TOOLCHAIN_FILE="$toolchain" \
        -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib -DBUILD_SHARED_LIBS=OFF \
        -DCMAKE_POLICY_VERSION_MINIMUM=3.5 "${@:3}" >/dev/null
    cmake --build "$work/$1/build" -j "$jobs" --target install >/dev/null
    finished "$1"
}

if source_of openssl 3.5.10-static 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 \
    "$github/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz"; then
    # Nothing may be loaded at run time: no configuration file, engine or module.
    # The built-in paths must also lie where ordinary users cannot create files,
    # because the engine starts with full rights.
    nowhere=/Windows/System32/config/none
    (cd "$work/openssl" &&
        ./Configure mingw64 --cross-compile-prefix=x86_64-w64-mingw32- --prefix="$nowhere" --openssldir="$nowhere" \
            --libdir=lib no-shared no-module no-engine no-autoload-config no-legacy no-apps no-tests no-docs >/dev/null &&
        make -s -j "$jobs" build_libs >/dev/null 2>&1 && make -s install_dev DESTDIR="$work/out" >/dev/null)
    cp -r "$work/out$nowhere/." "$prefix/"
    sed -i "s|^prefix=.*|prefix=$prefix|" "$prefix"/lib/pkgconfig/{openssl,libssl,libcrypto}.pc
    finished openssl
fi
if source_of lz4 1.11.1 683fed08a844ad012196381e40badf80c0bbe4962959761416d41c9e67d77ec7 \
    "$github/lz4/lz4/releases/download/v1.11.1/lz4-1.11.1.tar.gz"; then
    cmake_install lz4 build/cmake -DLZ4_BUILD_CLI=OFF -DBUILD_STATIC_LIBS=ON
fi
if source_of jsoncpp 1.9.7 830bf352d822d8558e9d0eb19d640d2e38536b4b6699c30a4488da09d5b1df18 \
    "$github/open-source-parsers/jsoncpp/archive/refs/tags/1.9.7.tar.gz"; then
    cmake_install jsoncpp . -DJSONCPP_WITH_TESTS=OFF -DBUILD_OBJECT_LIBS=OFF -DBUILD_STATIC_LIBS=ON
fi
if source_of xxhash 0.8.3 aae608dfe8213dfd05d909a57718ef82f30722c392344583d3f39050c7f29a80 \
    "$github/Cyan4973/xxHash/archive/refs/tags/v0.8.3.tar.gz"; then
    install -Dm644 "$work/xxhash/xxhash.h" "$prefix/include/xxhash.h"
    finished xxhash
fi
# Constants that the core's own Windows code refers to. We use none of that code.
tap_header="$prefix/include/tap-windows.h"
tap_hash=0b9ea5e4b4dc2c2764fde3383440af9a11a1ead3f2a4bbec674be40da384d10e
if ! echo "$tap_hash  $tap_header" | sha256sum -c --status 2>/dev/null; then
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 -o "$work/tap-windows.h" \
        https://raw.githubusercontent.com/OpenVPN/tap-windows6/9.27.0/src/tap-windows.h
    echo "$tap_hash  $work/tap-windows.h" | sha256sum -c --quiet
    install -Dm644 "$work/tap-windows.h" "$tap_header"
fi
# The version, hash and patches that OpenVPN 3 Core itself uses for Windows.
# shellcheck source=/dev/null
source "$core/deps/lib-versions"
if source_of asio "$ASIO_VERSION" "$ASIO_CSUM" "$github/chriskohlhoff/asio/archive/$ASIO_VERSION.tar.gz"; then
    for patch in "$core"/deps/asio/patches/*.patch; do patch -s -d "$work/asio" -p1 <"$patch"; done
    cp -r "$work/asio/asio/include" "$prefix/"
    finished asio
fi

cmake -S engine -B engine/build/windows -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_TOOLCHAIN_FILE="$toolchain" \
    -DCMAKE_PREFIX_PATH="$prefix"
PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig" cmake --build engine/build/windows -j "$jobs"
