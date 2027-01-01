#!/usr/bin/env bash
# How much of the code do the unit tests run? Writes target/coverage/lcov.info and
# prints the line coverage of each crate, also into the summary of a CI job. Fails if
# a crate with a floor in scripts/coverage-floors.txt is below it.
#
#   scripts/coverage.sh
#
# Only what `cargo test` runs counts: not the end-to-end tests, which run the
# programs as root in namespaces. Linux only.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

VERSION=0.9.4
SHA256=bbb821cd0a04d712d80a667724b86139373fdf534e51cdbf158ece6d90613267
tools="$PWD/target/tools"
out=target/coverage

fail() {
    echo "error: $*" >&2
    exit 1
}

[[ "$(uname -s)-$(uname -m)" == Linux-x86_64 ]] || fail "only Linux on x86-64"
if [[ ! -x "$tools/cargo-llvm-cov" || "$(cat "$tools/cargo-llvm-cov.sha256" 2>/dev/null)" != "$SHA256" ]]; then
    mkdir -p "$tools"
    archive="$(mktemp)"
    curl -sSfL --proto '=https' --proto-redir '=https' --retry 3 -o "$archive" \
        "https://github.com/taiki-e/cargo-llvm-cov/releases/download/v$VERSION/cargo-llvm-cov-x86_64-unknown-linux-musl.tar.gz"
    echo "$SHA256  $archive" | sha256sum -c --quiet || fail "cargo-llvm-cov: wrong checksum"
    tar xzf "$archive" -C "$tools" cargo-llvm-cov
    echo "$SHA256" >"$tools/cargo-llvm-cov.sha256"
    rm -f "$archive"
fi
export PATH="$tools:$PATH"
rustup component add llvm-tools-preview

mkdir -p "$out"
cargo llvm-cov clean --workspace
cargo llvm-cov --locked --workspace --lcov --output-path "$out/lcov.info"
cargo llvm-cov report --json --summary-only --output-path "$out/summary.json"

# Lines and covered lines of each directory below crates/, and of engine/.
jq -r --arg root "$PWD/" '
    [.data[0].files[] | (.filename | ltrimstr($root) | split("/")) as $path
        | {crate: (if $path[0] == "crates" then $path[1] else $path[0] end), lines: .summary.lines}]
    | group_by(.crate)[]
    | [.[0].crate, (map(.lines.count) | add), (map(.lines.covered) | add)] | @tsv' "$out/summary.json" >"$out/crates.tsv"
[[ -s "$out/crates.tsv" ]] || fail "no coverage was measured"

awk -v floors=scripts/coverage-floors.txt '
    BEGIN {
        while ((getline line < floors) > 0) {
            if (split(line, f, " ") == 2 && f[1] !~ /^#/) floor[f[1]] = f[2]
        }
        print "| Crate | Lines | Covered | Floor |"
        print "| :--- | ---: | ---: | ---: |"
    }
    {
        percent = $2 ? 100 * $3 / $2 : 0
        printf "| %s | %d | %.1f %% | %s |\n", $1, $2, percent, ($1 in floor) ? floor[$1] " %" : ""
        if ($1 in floor) {
            seen[$1] = 1
            if (percent < floor[$1]) { below = below " " $1 }
        }
    }
    END {
        # A floor for a crate that was not measured must not pass quietly.
        for (name in floor) if (!(name in seen)) below = below " " name "(not measured)"
        if (below != "") { print "\nBelow the floor:" below; exit 1 }
    }' "$out/crates.tsv" >"$out/summary.md" && status=0 || status=1
cat "$out/summary.md"
[[ -z "${GITHUB_STEP_SUMMARY:-}" ]] || cat "$out/summary.md" >>"$GITHUB_STEP_SUMMARY"
((status == 0)) || fail "coverage fell below a floor"
