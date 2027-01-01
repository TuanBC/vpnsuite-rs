#!/usr/bin/env bash
# Download the tools that packaging needs into target/tools, on Linux or in Git Bash
# on Windows, and check them against the hashes below:
#   cargo-auditable  records in each program which crates were compiled into it
#   cargo-about      collects their licences
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

AUDITABLE=0.7.7
ABOUT=0.9.2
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
                auditable=(x86_64-unknown-linux-gnu.tar.xz 4c8d3b08c3c34e9f2333367224dbbfb4aab68067698b43de59fe19aded3416dd)
                about=(x86_64-unknown-linux-musl 9099a59e820c38a68b9d65f300662a567d56562f9a10f6aa4c7e86c17c2566af)
                ;;
            aarch64)
                auditable=(aarch64-unknown-linux-gnu.tar.xz bcb2d46002a8dd8e94d0d669cb39d38c9651db2ae5d1f3f1f1bab516ee1e212c)
                about=(aarch64-unknown-linux-musl af5169282fb6f84e13471493f405437e43ac517744c9ae12fbe2cdf0a6f0e5a8)
                ;;
            *) fail "unsupported processor: $(uname -m)" ;;
        esac
        ;;
    MINGW* | MSYS*)
        exe=.exe
        auditable=(x86_64-pc-windows-msvc.zip 717ba2d3ed7997c501e9987ee7c94bebf9d7219b18b185a03009420ec7029c7d)
        about=(x86_64-pc-windows-msvc 1c03e5890238562497c2d89a3b75b02560af349c1fc3e713d3284f532a5cd748)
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
