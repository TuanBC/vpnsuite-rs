#!/usr/bin/env bash
# Print a short name for everything outside this repository that decides what the
# built engine is: the compiler, the build tools and the libraries of the system.
# The CI reuses a built engine only while this and its sources stay the same.
#
#   scripts/engine-toolchain.sh linux|mingw|msvc
set -euo pipefail
shopt -s inherit_errexit # without it, a tool that fails in $(...) is overlooked

packages() { # the exact versions of installed packages; fails if one is missing
    dpkg-query -W -f='${Package}=${Version}\n' "$@"
}

# Ask the tools that run for their versions: GitHub's runners have a cmake and a
# ninja of their own that come before those of the packages.
describe() {
    local programs visual_studio
    case "$1" in
    linux)
        uname -m
        g++ --version
        clang-tidy --version
        cmake --version
        ninja --version
        packages binutils libc6-dev linux-libc-dev libssl-dev libasio-dev liblz4-dev libxxhash-dev libjsoncpp-dev
        ;;
    mingw) # the compiler's own version does not change with an update of its package
        uname -m
        x86_64-w64-mingw32-g++-posix --version
        cmake --version
        ninja --version
        packages perl g++-mingw-w64-x86-64-posix gcc-mingw-w64-x86-64-posix gcc-mingw-w64-x86-64-posix-runtime \
            binutils-mingw-w64-x86-64 mingw-w64-common mingw-w64-x86-64-dev
        ;;
    msvc) # vcpkg's checkout has its scripts; engine/vcpkg.json pins the libraries
        programs="$(cygpath 'C:\Program Files (x86)')"
        visual_studio="$("$programs/Microsoft Visual Studio/Installer/vswhere.exe" -latest -property installationVersion)"
        [[ -n "$visual_studio" ]] || { echo "Visual Studio was not found" >&2; return 1; }
        echo "$visual_studio"
        ls "$programs/Windows Kits/10/Include" # the Windows SDKs
        git -C "$VCPKG_INSTALLATION_ROOT" rev-parse HEAD
        cmake --version
        ;;
    *)
        echo "usage: $0 linux|mingw|msvc" >&2
        return 2
        ;;
    esac
}

# Into a variable first, so that a tool that fails stops the script.
description="$(describe "${1:-}")"
sha256sum <<<"$description" | cut -c1-16
