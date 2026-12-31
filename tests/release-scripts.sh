#!/usr/bin/env bash
# Tries scripts/release.sh prepare and scripts/release-notes.sh on a copy of the
# repository. Needs git and cargo with the crates already downloaded.
set -euo pipefail
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failed=0

check() { # NAME COMMAND...
    local name="$1"
    shift
    if "$@" >"$work/out" 2>&1; then echo "PASS  $name"; else
        failed=$((failed + 1))
        echo "FAIL  $name   [$*]"
        sed 's/^/      /' "$work/out"
    fi
}
fails() { ! "$@"; }

# The files as they are now, committed or not.
mkdir "$work/repo"
(cd "$root" && git ls-files -z | xargs -0 cp --parents -t "$work/repo")
cd "$work/repo"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
git init -q -b main
git config user.name test
git config user.email test@localhost

changelog() { printf '# Changelog\n\n## [Unreleased]\n\n%s\n\n## [0.0.9] - 2000-01-01\n\n- Old.\n\n[0.0.9]: x\n' "$1" >CHANGELOG.md; }
commit() { git add -A && git commit -qm "$1"; }

changelog ""
commit empty
check "a release without changes written down is refused" fails scripts/release.sh prepare 9.9.9
check "  and nothing is changed" bash -c '[[ -z $(git status --porcelain) && $(git branch --show-current) == main ]]'

changelog $'### Security\n\n- A hole is closed.'
commit changes
check "notes of a release candidate come from Unreleased" bash -c 'scripts/release-notes.sh 9.9.9-rc.1 | grep -q "A hole is closed"'
check "  marked as a security fix" bash -c 'scripts/release-notes.sh 9.9.9-rc.1 | grep -qx "### Security"'
check "  with how to install" bash -c 'scripts/release-notes.sh 9.9.9-rc.1 | grep -q "sha256sum --ignore-missing"'
check "  and not the older changes" bash -c '! scripts/release-notes.sh 9.9.9-rc.1 | grep -q "Old\."'
check "a release without its own section has no notes" fails scripts/release-notes.sh 9.9.9
check "preparing a release candidate" scripts/release.sh prepare 9.9.9-rc.1
check "  keeps the changes under Unreleased" bash -c '! grep -q "9\.9\.9" CHANGELOG.md'
git switch -q main
check "preparing a release" scripts/release.sh prepare 9.9.9
check "  writes the version" grep -q '^version = "9.9.9"' Cargo.toml
check "  moves the changes to it" bash -c 'scripts/release-notes.sh 9.9.9 | grep -q "A hole is closed"'
check "  and leaves Unreleased empty" fails scripts/release-notes.sh Unreleased
check "  in one commit on its branch" bash -c '[[ $(git branch --show-current) == release/v9.9.9 && -z $(git status --porcelain) ]]'
version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$root/Cargo.toml")"
check "the real CHANGELOG.md can be released" bash -c \
    "cd '$root' && { scripts/release-notes.sh Unreleased || scripts/release-notes.sh '$version'; }"

echo "RESULT release-scripts: $failed failed"
((failed == 0))
