#!/usr/bin/env bash
# Security checks, the same here and in CI.
#
#   scripts/security-scan.sh [CHECK...]     default: every source check
#
# Source checks: inventory package semgrep trivy secrets dependencies workflows cpp shell core
# After a build:  binaries   hardening of the release programs
#                 clang      Clang's static analyzer on the engine
#                 auditable  the programs record their crates, and none is vulnerable
# After packaging: sbom      scan the bills of materials, including the C libraries
#                            (SBOMS="FILE..." chooses others than those in dist)
#
# Only free and open-source tools.
#
# On a pull request (PR_BASE=commit it starts from), the default leaves out "core"
# unless the pin changed: it depends on what upstream and the CVE database say that
# day, not on the change. The push to main, the weekly run and releases check it.
#
# Scanners are downloaded to target/tools and checked against the hashes below, those
# from PyPI against scripts/requirements/security.txt. Semgrep's rules are fetched by
# commit.
# Every check fails if its scanner covered nothing: silence is not a result.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

tools="$PWD/target/tools"
reports="$PWD/target/security"
mkdir -p "$tools" "$reports"
export PATH="$tools:$tools/venv/bin:$PATH"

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

# Every package, also those the scanners depend on, is checked against its hash.
python_tools() {
    local wanted
    wanted="$(sha256sum scripts/requirements/security.txt)"
    [[ -x "$tools/venv/bin/pip" && "$(cat "$tools/venv.sha256" 2>/dev/null)" == "$wanted" ]] && return
    python3 -m venv --clear "$tools/venv"
    pip install -q --disable-pip-version-check --require-hashes -r scripts/requirements/security.txt
    echo "$wanted" >"$tools/venv.sha256"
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

# The engine package must be able to leave this repository.
check_package() {
    local found
    found="$(cargo metadata --locked --no-deps --format-version 1 |
        jq -r '.packages[] | select(.name == "ovpn-engine") | .dependencies[] | select(.path != null) | .name')"
    [[ -z "$found" ]] || fail "ovpn-engine depends on crates of this workspace: $found"
    ! grep -n 'workspace *= *true' engine/Cargo.toml || fail "ovpn-engine inherits settings from the workspace"
    ! git grep -niE 'vpn-?suite|vpn-daemon' -- engine/src engine/examples engine/cpp || fail "ovpn-engine knows about this workspace"
    # Build it from the package alone, as a stranger would.
    rm -rf target/package/ovpn-engine-*
    cargo package --locked --allow-dirty -p ovpn-engine --quiet
    cargo package --allow-dirty -p ovpn-engine --list | grep -q '^cpp/main.cpp$' || fail "the C++ sources are missing"
    echo "ovpn-engine stands alone"
}

# The public rules, from one commit of their repository: the same commit, the same
# scan. The registry that "--config p/..." asks has no versions. To update, set the
# commit and its date; scripts/check-updates.sh says when it is time.
SEMGREP_RULES=bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3
SEMGREP_RULES_DATE=2026-12-14

semgrep_rules() {
    local dir="$tools/semgrep-rules"
    # --git-dir: without one here, git would answer for this repository.
    [[ "$(git --git-dir="$dir/.git" rev-parse -q --verify HEAD 2>/dev/null)" == "$SEMGREP_RULES" ]] && return
    rm -rf "$dir"
    git init -q "$dir"
    git -C "$dir" fetch -q --depth 1 "$github/semgrep/semgrep-rules.git" "$SEMGREP_RULES"
    git -C "$dir" -c advice.detachedHead=false checkout -q "$SEMGREP_RULES"
}

check_semgrep() {
    python_tools
    semgrep_rules
    local report="$reports/semgrep.json" rules="$tools/semgrep-rules.json"
    semgrep --validate --metrics=off --config .semgrep/rules.yml --quiet
    "$tools/venv/bin/python" -I scripts/semgrep-rules.py "$tools/semgrep-rules" .semgrep/rules.yml "$rules"
    semgrep scan --metrics=off --disable-version-check --error --json --output "$report" \
        --no-rewrite-rule-ids --config "$rules" . || {
        jq -r '.results[] | "\(.path):\(.start.line) \(.check_id)\n    \(.extra.message)"' "$report"
        jq -r '.errors[] | (.message // .long_msg)' "$report"
        fail "semgrep reported findings or could not run"
    }
    jq -e '(.paths.scanned | map(select(endswith(".rs"))) | length) >= 10' "$report" >/dev/null ||
        fail "semgrep did not scan the Rust sources"
    # Files it could not parse were not checked.
    jq -r '.errors[] | "note: \(.path // ""): \(.message)"' "$report" | cut -c1-200
    echo "semgrep: $(jq '.paths.scanned | length' "$report") files, rules of $SEMGREP_RULES_DATE, no findings"
}

download_trivy() {
    local arch=64bit sha256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
    if [[ "$(uname -m)" == aarch64 ]]; then
        arch=ARM64 sha256=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
    fi
    download trivy "$sha256" \
        "$github/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-$arch.tar.gz"
}

check_trivy() {
    download_trivy
    local skip=(--skip-dirs target --skip-dirs dist --skip-dirs engine/build --skip-dirs engine/third_party)
    trivy fs --quiet --scanners vuln,misconfig,secret --list-all-pkgs --format json --output "$reports/trivy.json" \
        --ignorefile .trivyignore.yaml \
        "${skip[@]}" .
    trivy convert --quiet --format table --exit-code 1 --ignorefile .trivyignore.yaml "$reports/trivy.json" ||
        fail "trivy reported findings"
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
    # Said here, because cargo-deny does not say which lock file to update, or how.
    cargo metadata --locked --manifest-path fuzz/Cargo.toml --format-version 1 >/dev/null ||
        fail "fuzz/Cargo.lock does not fit the manifests: run scripts/update-locks.sh"
    cargo-deny --manifest-path fuzz/Cargo.toml --locked --config deny.toml check advisories licenses sources
}

check_workflows() {
    python_tools
    zizmor --offline --quiet .github
    download actionlint 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 \
        "$github/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz"
    # Without ShellCheck, actionlint would skip the scripts in the workflows silently.
    command -v shellcheck >/dev/null || fail "shellcheck is not installed"
    local files=(.github/workflows/*.yml)
    actionlint -shellcheck=shellcheck -pyflakes= "${files[@]}"
    echo "actionlint: ${#files[@]} workflows"
}

check_cpp() {
    cppcheck --version
    cppcheck --std=c++20 --enable=warning,portability,performance --inline-suppr --suppress=missingInclude \
        --error-exitcode=1 --quiet engine/cpp
}

check_shell() {
    local scripts
    mapfile -t scripts < <(git grep -lE '^#!.*\b(ba)?sh\b')
    ((${#scripts[@]} > 5)) || fail "no scripts found"
    # SC2016: single quotes around $ are deliberate where a script is written out.
    shellcheck -x --severity=info --exclude=SC2016,SC1091 "${scripts[@]}"
    echo "shellcheck: ${#scripts[@]} scripts"
}

# No scanner recognises the vendored OpenVPN 3 Core, so ask the CVE database and
# upstream directly. The version ranges in the database are unreliable: every ID
# has to be reviewed by a person and noted in engine/reviewed-cves.txt.
#
# The database files the Core under more than one product name, and names none for
# a CVE it has not analysed yet. So search the descriptions, too.
check_core() {
    local pinned latest known=0 id
    pinned="$(sed -n 's|^readonly CORE_TAG="release/\(.*\)"|\1|p' scripts/fetch-openvpn3-core.sh)"
    for _ in 1 2 3 4 5; do # the network fails now and then; curl below retries by itself
        latest="$(git ls-remote --tags --refs "$github/OpenVPN/openvpn3.git" 'release/*' | sed 's|.*/||' | sort -V | tail -1)" &&
            break
        sleep 6
    done
    [[ -n "$pinned" && -n "$latest" ]] || fail "cannot read the versions of OpenVPN 3 Core"
    local query ids=""
    for query in 'keywordSearch=OpenVPN%203%20Core' 'virtualMatchString=cpe:2.3:a:openvpn:openvpn_3'; do
        curl -sSf --proto '=https' --retry 5 --retry-delay 6 -m 60 -o "$reports/core-cves.json" \
            "https://services.nvd.nist.gov/rest/json/cves/2.0?$query"
        # Each search finds some; an empty answer means that it did not work.
        jq -e '.vulnerabilities | length > 0' "$reports/core-cves.json" >/dev/null ||
            fail "the CVE database returned nothing for $query"
        ids+="$(jq -r '.vulnerabilities[].cve.id' "$reports/core-cves.json")"$'\n'
        sleep 6 # without a key, the database allows five requests in 30 s
    done
    while read -r id; do
        [[ -n "$id" ]] || continue
        known=$((known + 1))
        grep -q "^$id " engine/reviewed-cves.txt || fail "$id affects OpenVPN 3 Core and is not reviewed"
    done < <(sort -u <<<"$ids")
    [[ "$pinned" == "$latest" ]] || fail "OpenVPN 3 Core $latest is out, $pinned is pinned"
    echo "OpenVPN 3 Core $pinned is the latest release; $known known CVEs reviewed"
}

check_binaries() {
    local file info
    for file in target/release/{vpn-daemon,vpn-gui,vpnctl,wg-userspace} engine/build/engine/ovpn3-engine; do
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

# The programs that ship: what scanners read from them, and whether it is safe.
check_auditable() {
    download_trivy
    local dir name report="$reports/binaries.json"
    dir="$(mktemp -d)"
    for name in vpn-daemon vpn-gui vpnctl wg-userspace; do
        cp "target/release/$name" "$dir/" || fail "target/release/$name is not built"
    done
    trivy rootfs --quiet --scanners vuln --list-all-pkgs --format json --output "$report" "$dir"
    rm -rf "$dir"
    for name in vpn-daemon vpn-gui vpnctl wg-userspace; do
        jq -e --arg name "$name" 'any(.Results[]?; .Target == $name and (.Packages | length) > 10)' "$report" >/dev/null ||
            fail "$name does not record its crates: build it as scripts/package.sh does"
    done
    trivy convert --quiet --format table --exit-code 1 "$report" || fail "trivy reported findings"
    echo "$(jq '[.Results[].Packages[]? | "\(.Name) \(.Version)"] | unique | length' "$report") crates recorded in the programs"
}

# Bills of materials, which also name the C libraries that no other check sees:
# OpenSSL and others linked into the Windows engine. Matched by CPE, so a wrong
# name finds nothing: each check plants an old version of the real entry.
check_sbom() {
    download grype eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe \
        "$github/anchore/grype/releases/download/v0.124.0/grype_0.124.0_linux_amd64.tar.gz"
    export GRYPE_CHECK_FOR_APP_UPDATE=false GRYPE_DB_CACHE_DIR="$tools/grype-db"
    local files=() file report
    if [[ -n "${SBOMS:-}" ]]; then
        read -ra files <<<"$SBOMS"
    else
        for file in dist/release{,-arm64,-fedora,-windows}/*.cdx.json; do
            [[ -f "$file" ]] && files+=("$file")
        done
    fi
    ((${#files[@]})) || fail "no SBOM to scan"

    # A library with known holes, planted: if it is not found, nothing would be.
    local canary="$reports/canary.cdx.json"
    jq -n '{bomFormat: "CycloneDX", specVersion: "1.6", version: 1, components: [{type: "library", name: "openssl",
        version: "3.0.0", "bom-ref": "openssl", cpe: "cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*"}]}' >"$canary"
    grype "sbom:$canary" -q -o json | jq -e '.matches | length > 0' >/dev/null ||
        fail "grype does not find the planted old OpenSSL"

    for file in "${files[@]}"; do
        jq -e '.components | length > 100' "$file" >/dev/null || fail "$file: not the SBOM of this program"
        ! jq -e 'any(.components[]; .name == "libfuzzer-sys")' "$file" >/dev/null ||
            fail "$file lists what only the fuzz targets in fuzz/ use"
        # OpenVPN 3 Core as this file names it, but in a version with a known hole.
        jq '.components |= map(select(.name == "openvpn3-core")
            | (.cpe, .properties[]?.value) |= (split(":") | .[5] = "3.8.0" | join(":"))
            | .version = "3.8.0" | del(.purl))' "$file" >"$canary"
        grype "sbom:$canary" -q -o json | jq -e 'any(.matches[]; .vulnerability.id == "CVE-2023-6247")' >/dev/null ||
            fail "$file: a vulnerability of OpenVPN 3 Core would not be found"
        report="$reports/grype-$(basename "$file")"
        grype "sbom:$file" -q -o json >"$report" || fail "grype could not scan $file"
        jq -e '.matches | length == 0' "$report" >/dev/null || {
            jq -r '.matches[] | "\(.artifact.name) \(.artifact.version): \(.vulnerability.id) \(.vulnerability.severity)"' "$report"
            fail "$file has known vulnerabilities"
        }
        echo "$file: $(jq '.components | length' "$file") components, no known vulnerabilities"
    done
}

# Follows every path through the engine: leaks, null pointers, use after free.
check_clang() {
    local database=engine/build/engine/compile_commands.json
    [[ -f "$database" ]] || fail "build the engine first"
    clang-tidy --version | grep -i version
    clang-tidy -p "$(dirname "$database")" --quiet --warnings-as-errors='*' \
        --checks='-*,clang-analyzer-*,bugprone-*,cert-*,concurrency-*,-bugprone-easily-swappable-parameters' \
        --header-filter='engine/cpp/.*' engine/cpp/main.cpp 2>"$reports/clang.txt" || {
        tail -5 "$reports/clang.txt"
        fail "clang-tidy reported findings or could not run"
    }
}

if (($# == 0)); then
    set -- inventory package semgrep trivy secrets dependencies workflows cpp shell
    # If git cannot compare, "core" runs.
    if [[ -n "${PR_BASE:-}" ]] &&
        git diff --quiet "$PR_BASE" HEAD -- scripts/fetch-openvpn3-core.sh engine/reviewed-cves.txt scripts/security-scan.sh; then
        echo "not on this pull request: core"
    else
        set -- "$@" core
    fi
fi
for check in "$@"; do
    declare -F "check_$check" >/dev/null || fail "unknown check: $check"
    echo "== $check"
    "check_$check"
done
echo "All checks passed: $*"
