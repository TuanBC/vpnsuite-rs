#!/usr/bin/env bash
# Security checks, the same here and in CI.
#
#   scripts/security-scan.sh [CHECK...]     default: every source check
#
# Source checks: inventory semgrep trivy secrets dependencies workflows cpp shell
# After a build:  binaries   hardening of the release programs
#
# Scanners are downloaded to target/tools and checked against the hashes below.
# Every check fails if its scanner covered nothing: silence is not a result.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

tools="$PWD/target/tools"
reports="$PWD/target/security"
mkdir -p "$tools" "$reports"
export PATH="$tools:$tools/venv/bin:$PATH"

SEMGREP=1.190.0
ZIZMOR=1.34.0
github=https://github.com

fail() {
    echo "error: $*" >&2
    exit 1
}

download() { # NAME SHA256 URL
    [[ -x "$tools/$1" && "$(cat "$tools/$1.sha256" 2>/dev/null)" == "$2" ]] && return
    local archive
    archive="$(mktemp)"
    curl -sSfL --proto '=https' --retry 3 -o "$archive" "$3"
    echo "$2  $archive" | sha256sum -c --quiet || fail "$1: wrong checksum"
    tar xzf "$archive" -C "$tools" --no-anchored --transform 's|.*/||' "$1"
    echo "$2" >"$tools/$1.sha256"
    rm -f "$archive"
}

python_tool() { # NAME VERSION
    [[ -x "$tools/venv/bin/pip" ]] || python3 -m venv "$tools/venv"
    pip show "$1" 2>/dev/null | grep -qx "Version: $2" || pip install -q --disable-pip-version-check "$1==$2"
}

forbid() { # DESCRIPTION GIT-GREP-ARGUMENTS...
    local description="$1" found status=0
    shift
    found="$(LC_ALL=C.UTF-8 git grep -nI "$@")" || status=$?
    case "$status" in
        0) fail "$description:"$'\n'"$found" ;;
        1) ;; # no match
        *) fail "the search for \"$description\" did not run" ;;
    esac
}

# What is in the repository, and is there anything that scanners overlook?
check_inventory() {
    if command -v tree >/dev/null; then
        git ls-files | tree --fromfile --noreport .
    else
        git ls-files
    fi | tee "$reports/tree.txt"

    local file binaries=() self=':!scripts/security-scan.sh'
    while IFS= read -r -d '' file; do
        [[ -s "$file" ]] && ! grep -qI . "$file" && [[ "$file" != docs/images/*.png ]] && binaries+=("$file")
    done < <(git ls-files -z)
    ((${#binaries[@]} == 0)) || fail "unexpected binary files: ${binaries[*]}"

    [[ -z "$(git ls-files -s | grep '^120000')" ]] || fail "the repository contains symbolic links"

    # Invisible characters can make code read differently from what it does.
    forbid "invisible characters" -P '[\x{202A}-\x{202E}\x{2066}-\x{2069}\x{200B}-\x{200F}\x{FEFF}]' -- ':!LICENSE'
    # Downloads must be encrypted, and never go straight into a shell.
    forbid "a download is run directly" -E '(curl|wget)[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|z|da)?sh\b' -- "$self"
    forbid "certificate checks are off" -E '(curl|wget).*(--insecure|--no-check-certificate|[[:space:]]-[a-zA-Z]*k[[:space:]])' -- "$self"
    echo "$(git ls-files | wc -l) files; $(git grep -c 'unsafe {' -- '*.rs' | awk -F: '{n += $2} END {print n + 0}') unsafe blocks"
}

check_semgrep() {
    python_tool semgrep "$SEMGREP"
    local report="$reports/semgrep.json" args=() rules
    for rules in p/default p/rust p/c p/python p/github-actions p/secrets p/security-audit p/command-injection \
        .semgrep/rules.yml; do
        args+=(--config "$rules")
    done
    # Clippy's undocumented_unsafe_blocks does this job better: it wants a reason
    # for each block instead of reporting them all.
    args+=(--exclude-rule rust.lang.security.unsafe-usage.unsafe-usage)
    semgrep --validate --metrics=off --config .semgrep/rules.yml --quiet
    semgrep scan --metrics=off --error --json --output "$report" "${args[@]}" . || {
        jq -r '.results[] | "\(.path):\(.start.line) \(.check_id)\n    \(.extra.message)"' "$report"
        jq -r '.errors[] | (.message // .long_msg)' "$report"
        fail "semgrep reported findings or could not run"
    }
    jq -e '(.paths.scanned | map(select(endswith(".rs"))) | length) >= 10' "$report" >/dev/null ||
        fail "semgrep did not scan the Rust sources"
    # Files it could not parse were not checked.
    jq -r '.errors[] | "note: \(.path // ""): \(.message)"' "$report" | cut -c1-200
    echo "semgrep: $(jq '.paths.scanned | length' "$report") files, no findings"
}

check_trivy() {
    download trivy c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 \
        "$github/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz"
    local skip=(--skip-dirs target --skip-dirs dist --skip-dirs engine/build --skip-dirs engine/third_party)
    trivy fs --quiet --scanners vuln,misconfig,secret --list-all-pkgs --format json --output "$reports/trivy.json" \
        "${skip[@]}" .
    trivy convert --quiet --format table --exit-code 1 "$reports/trivy.json" || fail "trivy reported findings"
    jq -e '[.Results[]?.Packages[]?] | length > 100' "$reports/trivy.json" >/dev/null ||
        fail "trivy did not find the dependencies"
}

check_secrets() {
    download gitleaks 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb \
        "$github/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz"
    gitleaks git --no-banner --redact . # the whole history
    gitleaks dir --no-banner --redact --config .gitleaks.toml .
}

check_dependencies() {
    download cargo-deny f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c \
        "$github/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz"
    cargo-deny --locked check
}

check_workflows() {
    python_tool zizmor "$ZIZMOR"
    zizmor --offline --quiet .github
}

check_cpp() {
    cppcheck --version
    cppcheck --std=c++20 --enable=warning,portability,performance --inline-suppr --suppress=missingInclude \
        --error-exitcode=1 --quiet engine/src
}

check_shell() {
    local scripts
    mapfile -t scripts < <(git grep -lE '^#!.*\b(ba)?sh\b')
    ((${#scripts[@]} > 5)) || fail "no scripts found"
    # SC2016: single quotes around $ are deliberate where a script is written out.
    shellcheck -x --severity=info --exclude=SC2016,SC1091 "${scripts[@]}"
    echo "shellcheck: ${#scripts[@]} scripts"
}

check_binaries() {
    local file info
    for file in target/release/{vpn-daemon,vpn-gui,vpnctl} engine/build/engine/ovpn3-engine; do
        [[ -x "$file" ]] || fail "$file is not built"
        info="$(readelf -Wldh "$file")"
        grep -q 'Type: *DYN' <<<"$info" || fail "$file: not position independent"
        grep -q 'GNU_RELRO' <<<"$info" || fail "$file: no RELRO"
        grep -qE 'BIND_NOW|Flags:.*NOW' <<<"$info" || fail "$file: relocations stay writable"
        ! grep -E 'GNU_STACK' <<<"$info" | grep -q 'RWE' || fail "$file: executable stack"
        ! grep -qE 'R(UN)?PATH' <<<"$info" || fail "$file: has a library search path"
        if [[ "$file" == engine/* ]]; then
            info="$(readelf -Ws "$file")" # not a pipe: grep -q would end it early
            grep -q __stack_chk_fail <<<"$info" || fail "$file: no stack protector"
        fi
        echo "$file: hardened"
    done
}

(($#)) || set -- inventory semgrep trivy secrets dependencies workflows cpp shell
for check in "$@"; do
    declare -F "check_$check" >/dev/null || fail "unknown check: $check"
    echo "== $check"
    "check_$check"
done
echo "All checks passed: $*"
