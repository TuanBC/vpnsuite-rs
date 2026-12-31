#!/usr/bin/env bash
# Fuzz what reads input that others write, each target for SECONDS (default 30).
# Fails on a crash, a hang or runaway memory; the input that did it is then in
# fuzz/artifacts/.
#
# usage: fuzz.sh [SECONDS [TARGET...]]
set -euo pipefail
cd "$(dirname "$0")/.."

seconds="${1:-30}"
(($# == 0)) || shift
targets=("$@")
((${#targets[@]})) || targets=(openvpn-profile wireguard-profile ipc engine-line)

FUZZ_VERSION=0.13.2
if ! cargo fuzz --version 2>/dev/null | grep -q " $FUZZ_VERSION$"; then
    export PATH="$PWD/target/tools/bin:$PATH"
    cargo fuzz --version 2>/dev/null | grep -q " $FUZZ_VERSION$" ||
        cargo install --locked --root target/tools "cargo-fuzz@$FUZZ_VERSION"
fi

for target in "${targets[@]}"; do
    echo "== $target"
    mkdir -p "fuzz/corpus/$target"
    # Without sanitizers, the pinned stable compiler is enough. The code under
    # test is safe Rust; overflow and debug checks are on.
    options=(-max_total_time="$seconds" -max_len=65536 -timeout=10 -rss_limit_mb=2048)
    [[ ! -f "fuzz/dictionaries/$target.dict" ]] || options+=(-dict="$PWD/fuzz/dictionaries/$target.dict")
    cargo fuzz run --sanitizer none "$target" "fuzz/corpus/$target" "fuzz/seeds/$target" -- "${options[@]}"
done
