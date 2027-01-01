#!/usr/bin/env bash
# Release in two steps, because main only accepts pull requests. What changed must
# be written under "Unreleased" in CHANGELOG.md first; it becomes the release notes.
#
#   scripts/release.sh prepare 0.2.0    commit the new version on branch release/v0.2.0
#   scripts/release.sh tag              on an up-to-date main: tag it and push the tag
#
# Pushing the tag starts .github/workflows/release.yml, which publishes. Use a
# version such as 0.2.0-rc.1 for a pre-release.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

fail() {
    echo "error: $*" >&2
    exit 1
}
[[ -z "$(git status --porcelain)" ]] || fail "there are uncommitted changes"

case "${1:-}" in
    prepare)
        version="${2:-}"
        [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]] || fail "give a version such as 0.2.0"
        ! git rev-parse -q --verify "refs/tags/v$version" >/dev/null || fail "v$version already exists"
        scripts/release-notes.sh Unreleased >/dev/null || fail "describe the changes under [Unreleased] in CHANGELOG.md first"
        git switch -c "release/v$version"
        # A release candidate leaves them there, for the release itself.
        if [[ "$version" != *-rc.* ]]; then
            sed -i "s/^## \[Unreleased\]$/## [Unreleased]\n\n## [$version] - $(date -u +%Y-%m-%d)/" CHANGELOG.md
        fi
        sed -i "/^\[workspace.package\]/,/^\[/s/^version = .*/version = \"$version\"/" Cargo.toml
        cargo update --workspace --offline --quiet # the lock file names our crates too
        git commit -qam "Release $version"
        echo "Now push release/v$version, open a pull request, merge it, and run: scripts/release.sh tag"
        ;;
    tag)
        git fetch -q origin main --tags
        [[ "$(git rev-parse HEAD)" == "$(git rev-parse origin/main)" ]] || fail "check out the newest main first"
        version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)"
        ! git rev-parse -q --verify "refs/tags/v$version" >/dev/null || fail "v$version already exists"
        scripts/release-notes.sh "$version" >/dev/null || fail "CHANGELOG.md has no notes for $version"
        git tag -a "v$version" -m "VPN Suite $version"
        git push origin "refs/tags/v$version"
        ;;
    *)
        sed -n '2,9p' "$0"
        exit 2
        ;;
esac
