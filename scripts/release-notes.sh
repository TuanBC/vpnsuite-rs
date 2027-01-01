#!/usr/bin/env bash
# The notes of a release: its section of CHANGELOG.md, then how to install and check
# the files. A pre-release without a section of its own takes "Unreleased". Fails if
# nothing is written there.
#
#   scripts/release-notes.sh VERSION [CHANGELOG]
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

(($#)) || { echo "usage: scripts/release-notes.sh VERSION [CHANGELOG]" >&2; exit 2; }
version="$1" changelog="${2:-CHANGELOG.md}"

section() { # VERSION: the text under "## [VERSION]", without the links at the end
    awk -v head="## [$1]" 'index($0, "## ") == 1 { on = index($0, head) == 1; next } /^\[[^]]*\]: / { next } on' "$changelog"
}
notes="$(section "$version")"
if [[ -z "$notes" && "$version" == *-rc.* ]]; then
    notes="$(section Unreleased)"
fi
grep -q '^- ' <<<"$notes" || { echo "error: $changelog says nothing about $version" >&2; exit 1; }

printf '%s\n' "$notes" | sed '/./,$!d' # without the empty lines at the start
cat <<'INSTALL'

## Install

**Ubuntu 24.04:** download the `.deb` and `SHA256SUMS` into one folder, then:

```bash
sha256sum --ignore-missing -c SHA256SUMS
sudo apt install ./vpnsuite_*_amd64.deb
sudo usermod -aG vpnsuite "$USER"   # who may control the VPN; sign out and in again
```

**64-bit ARM (Ubuntu 24.04) and Fedora, experimental:** the CI installs and tests them, but nobody has used them on a
real desktop. Take `*_arm64.deb` with `SHA256SUMS-arm64`, or `*.rpm` with `SHA256SUMS-fedora` and
`sudo dnf install ./vpnsuite-*.rpm`.

**Windows 10 (version 2004) or newer, experimental:** the CI tests the installer and the portable version on
Windows, and connects the installed one to test servers with split tunnels over IPv4 only. Prefer the installer: in the portable version, the part that talks to VPN
servers keeps administrator rights. The files are not signed, so Windows warns about an unknown publisher.
Compare the output of `Get-FileHash` for your download with its line in `SHA256SUMS-windows`.

The `*.cdx.json` files list what is inside the programs.
INSTALL
