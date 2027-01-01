#!/usr/bin/env bash
# Which of the versions that scripts hold by hand are behind their upstream? Prints
# one line for each, and nothing if all are current. Fails if an upstream cannot be
# read: then nothing is known.
#
# Dependabot watches the rest (.github/dependabot.yml): the crates, the actions, Rust,
# the vcpkg baseline and the scanners from PyPI. Take a new version a week after it is
# out, as for crates, and put its checksum beside it.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

fail() {
    echo "error: $*" >&2
    exit 1
}

# The part of the newest tag of a GitHub repository that the pattern (sed) captures.
newest_tag() { # REPOSITORY PATTERN
    local tags
    for _ in 1 2 3 4 5; do # the network fails now and then
        tags="$(git ls-remote --tags --refs "https://github.com/$1.git")" && break
        sleep 6
    done
    sed -n "s|.*refs/tags/$2\$|\\1|p" <<<"${tags:-}" | sort -V | tail -1
}
# The newest file of this form on a download page.
newest_file() { # URL PREFIX
    curl -sSf --proto '=https' --retry 5 --retry-delay 6 -m 60 "$1" |
        grep -oE "$2-[0-9]+(\.[0-9]+)*\.zip" | sed "s/^$2-//; s/\.zip\$//" | sort -V | tail -1
}
# The first capture of a sed pattern in a file.
pinned() { # FILE PATTERN
    sed -n "s|$2|\\1|p" "$1" | head -1
}
report() { # NAME FILE PINNED NEWEST
    [[ -n "$3" ]] || fail "$1: no version found in $2"
    [[ -n "$4" ]] || fail "$1: cannot read what upstream has"
    [[ "$3" == "$4" ]] || echo "- $1: $2 pins $3, upstream has $4"
}

v='\([0-9][0-9.]*\)' # a version
file=scripts/fetch-openvpn3-core.sh
report "OpenVPN 3 Core" "$file" "$(pinned "$file" "^readonly CORE_TAG=\"release/$v\"")" \
    "$(newest_tag OpenVPN/openvpn3 "release/$v")"

file=scripts/coverage.sh
report cargo-llvm-cov "$file" "$(pinned "$file" "^VERSION=$v\$")" "$(newest_tag taiki-e/cargo-llvm-cov "v$v")"

file=scripts/security-scan.sh
report Trivy "$file" "$(pinned "$file" ".*trivy/releases/download/v$v/.*")" "$(newest_tag aquasecurity/trivy "v$v")"
report gitleaks "$file" "$(pinned "$file" ".*gitleaks/releases/download/v$v/.*")" "$(newest_tag gitleaks/gitleaks "v$v")"
report cargo-deny "$file" "$(pinned "$file" ".*cargo-deny/releases/download/$v/.*")" "$(newest_tag EmbarkStudios/cargo-deny "$v")"
report grype "$file" "$(pinned "$file" ".*grype/releases/download/v$v/.*")" "$(newest_tag anchore/grype "v$v")"
report actionlint "$file" "$(pinned "$file" ".*actionlint/releases/download/v$v/.*")" "$(newest_tag rhysd/actionlint "v$v")"

# The Semgrep rules have no releases, and change many times a week: once a month is
# often enough. No commit is named here, so that the line stays the same for a while.
rules="$(pinned "$file" "^SEMGREP_RULES=\([0-9a-f]\{40\}\)\$")"
date="$(pinned "$file" "^SEMGREP_RULES_DATE=\([0-9-]*\)\$")"
[[ -n "$rules" && -n "$date" ]] || fail "Semgrep rules: no version found in $file"
head=""
for _ in 1 2 3 4 5; do # the network fails now and then
    head="$(git ls-remote https://github.com/semgrep/semgrep-rules.git HEAD | cut -f1)" && break
    sleep 6
done
[[ -n "$head" ]] || fail "Semgrep rules: cannot read what upstream has"
if [[ "$head" != "$rules" ]] && (($(date +%s) - $(date -d "$date" +%s) > 30 * 86400)); then
    echo "- Semgrep rules: $file pins a commit of $date, upstream has newer ones"
fi

file=scripts/build-tools.sh
report cargo-auditable "$file" "$(pinned "$file" "^AUDITABLE=$v")" "$(newest_tag rust-secure-code/cargo-auditable "v$v")"
report cargo-about "$file" "$(pinned "$file" "^ABOUT=$v")" "$(newest_tag EmbarkStudios/cargo-about "$v")"

file=scripts/fuzz.sh
report cargo-fuzz "$file" "$(pinned "$file" "^FUZZ_VERSION=$v")" "$(newest_tag rust-fuzz/cargo-fuzz "$v")"

# Inno Setup names its tags is-6_7_4. A new major version is a decision, not an update.
file=.github/workflows/package.yml
inno="$(pinned "$file" ".*/innosetup-$v\.exe.*")"
report "Inno Setup ${inno%%.*}" "$file" "$inno" "$(newest_tag jrsoftware/issrc "is-\(${inno%%.*}_[0-9_]*\)" | tr _ .)"

file=.github/workflows/package.yml # the Windows end-to-end test
report OpenVPN "$file" "$(pinned "$file" ".*/OpenVPN-$v-I[0-9]*-amd64\.msi.*")" "$(newest_tag OpenVPN/openvpn "v$v")"
report QEMU "$file" "$(pinned "$file" ".*/qemu-w64-setup-$v\.exe.*")" \
    "$(curl -sSf --proto '=https' --retry 5 --retry-delay 6 -m 60 https://qemu.weilnetz.de/w64/ |
        grep -oE 'qemu-w64-setup-[0-9]+\.exe' | grep -oE '[0-9]{8}' | sort | tail -1)"

file=scripts/build-engine-windows.sh # the libraries of the MinGW build, for the Wine test
openssl="$(pinned "$file" ".*source_of openssl $v.*")"
line="${openssl%.*}" # stay on the long-term release line
report "OpenSSL $line" "$file" "$openssl" "$(newest_tag openssl/openssl "openssl-\(${line//./\\.}\.[0-9]*\)")"
report lz4 "$file" "$(pinned "$file" ".*source_of lz4 $v .*")" "$(newest_tag lz4/lz4 "v$v")"
report jsoncpp "$file" "$(pinned "$file" ".*source_of jsoncpp $v .*")" "$(newest_tag open-source-parsers/jsoncpp "$v")"
report xxhash "$file" "$(pinned "$file" ".*source_of xxhash $v .*")" "$(newest_tag Cyan4973/xxHash "v$v")"
report tap-windows6 "$file" "$(pinned "$file" ".*tap-windows6/$v/.*")" "$(newest_tag OpenVPN/tap-windows6 "$v")"

file=packaging/windows/hashes.iss # the signed libraries in the Windows files
define() { pinned "$file" "^#define $1 \"$v\".*"; }
report Wintun "$file" "$(define WintunVersion)" "$(newest_file https://www.wintun.net/ wintun)"
report wireguard-nt "$file" "$(define WireGuardVersion)" \
    "$(newest_file https://download.wireguard.com/wireguard-nt/ wireguard-nt)"
