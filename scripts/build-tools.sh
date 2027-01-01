#!/usr/bin/env bash
# Download the tools that packaging needs into target/tools, on Linux or in Git Bash
# on Windows, and check them against the hashes below:
#   cargo-auditable  records in each program which crates were compiled into it
#   cargo-about      collects their licences
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

AUDITABLE=0.7.8
ABOUT=0.9.3
tools="$PWD/target/tools"
github=https://github.com

fail() {
    echo "error: $*" >&2
    exit 1
}

case "$(uname -s)" in
    Linux)
        exe=
        case "$(uname -m)" in
            x86_64)
                auditable=(x86_64-unknown-linux-gnu.tar.xz b45933cd4e6ad7be0b70bf62de81efd7ff33c6d254bfba059137aa0a6a9b6783)
                about=(x86_64-unknown-linux-musl 3ad1e94ea1e63d69d1961f4fb15ccbbe9575d906111f96d2cb4dce6df48f71b4)
                ;;
            aarch64)
                auditable=(aarch64-unknown-linux-gnu.tar.xz a5c316bafde3585b85c55c568dbb9153f144f7dbbaa6c663c2a9037e3df66fe9)
                about=(aarch64-unknown-linux-musl eb4d9ff6ebd2518152a8308729431a04b3836e71d2bd5ead7aea69f91a71162e)
                ;;
            *) fail "unsupported processor: $(uname -m)" ;;
        esac
        ;;
    MINGW* | MSYS*)
        exe=.exe
        auditable=(x86_64-pc-windows-msvc.zip c6c104a0f9d9ca84d907eff894a07ac8d21072fd30b243b989849548da46904f)
        about=(x86_64-pc-windows-msvc 9e2942533ef1c592c4a70bdb384cae1550a3f5fc9ae40379b6662e3d2f16fe02)
        ;;
    *) fail "unsupported system" ;;
esac

fetch() { # PROGRAM SHA256 URL
    local file="$tools/$1$exe" work archive
    [[ -x "$file" && "$(cat "$tools/$1.sha256" 2>/dev/null)" == "$2" ]] && return
    work="$(mktemp -d)"
    archive="$work/${3##*/}"
    curl -sSfL --proto '=https' --proto-redir '=https' --retry 3 -o "$archive" "$3"
    echo "$2  $archive" | sha256sum -c --quiet || fail "$1: wrong checksum"
    mkdir "$work/x"
    if [[ "$archive" == *.zip ]]; then # Git's tar cannot read ZIP files, Windows' own can
        "$(cygpath "$SYSTEMROOT")/System32/tar.exe" -xf "$(cygpath -w "$archive")" -C "$(cygpath -w "$work/x")"
    else
        tar -xf "$archive" -C "$work/x"
    fi
    mkdir -p "$tools"
    find "$work/x" -type f -name "$1$exe" -exec cp {} "$file" \;
    chmod +x "$file"
    echo "$2" >"$tools/$1.sha256"
    rm -rf "$work"
}

fetch cargo-auditable "${auditable[1]}" \
    "$github/rust-secure-code/cargo-auditable/releases/download/v$AUDITABLE/cargo-auditable-${auditable[0]}"
fetch cargo-about "${about[1]}" \
    "$github/EmbarkStudios/cargo-about/releases/download/$ABOUT/cargo-about-$ABOUT-${about[0]}.tar.gz"
