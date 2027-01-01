#!/usr/bin/env bash
# Tries scripts/release.sh prepare and scripts/release-notes.sh on a copy of the
# repository, and the weekly report of .github/workflows/watch.yml with a stand-in
# for gh. Needs git and cargo with the crates already downloaded.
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
check "  and no portable version on offer" bash -c '! scripts/release-notes.sh 9.9.9-rc.1 | grep -qi "portable"'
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

# The last step of watch.yml, as it is there.
mkdir "$work/watch" "$work/bin"
awk '/- name: Open an issue, or update the open one/ { step = 1; next }
     step && /^        run: \|$/ { run = 1; next }
     run { print substr($0, 11) }' "$root/.github/workflows/watch.yml" >"$work/report.sh"
cat >"$work/bin/gh" <<'GH'
#!/usr/bin/env bash
# Records what would change, and keeps the text of the one issue.
case "$1 $2" in
    "issue list") echo "${ISSUE:-}" ;;
    "issue view") cat body.md ;;
    *)
        echo "$2" >>calls
        [[ "$2" != create && "$2" != edit ]] || cp findings.md body.md
        ;;
esac
GH
chmod +x "$work/bin/gh"
report() { # OPEN-ISSUE RESULT-OF-THE-CHECKS LIST-OF-UPDATES: prints what it did to issues
    (
        cd "$work/watch" || return
        rm -f findings.md
        : >calls
        printf '%s' "$3" >updates.md
        PATH="$work/bin:$PATH" ISSUE="$1" RUN=https://example.invalid/run/$RANDOM UPDATES=success \
            PUBLISHED="$2" SANITIZE=success FUZZ=success bash -e "$work/report.sh" >&2 || return
        tr '\n' ' ' <calls
    )
}
did() { # EXPECTED REPORT-ARGUMENTS...
    local expected="$1" got
    shift
    got="$(report "$@")" || return 1
    echo "did: $got"
    [[ "$got" == "$expected" ]]
}
check "weekly report: nothing to say, no issue" did "" "" success ""
check "  news opens an issue" did "create " "" success "- a is behind"
check "  the same news again stays quiet" did "edit " 7 success "- a is behind"
check "  other news is told in a comment" did "edit comment " 7 success "- b is behind"
check "  a failed check, too" did "edit comment " 7 failure "- b is behind"
check "  also when it failed before" did "edit comment " 7 failure "- b is behind"
check "  and when all is well, the issue closes" did "close " 7 success ""

# The step of release.yml that asks whether the CI passed, as it is there, with a
# stand-in for gh that answers from files.
awk '/- name: The CI must have passed for this commit/ { step = 1; next }
     step && /^        run: \|$/ { run = 1; next }
     run && /^      [-#]/ { exit }
     run { print substr($0, 11) }' "$root/.github/workflows/release.yml" >"$work/passed.sh"
mkdir "$work/ci"
cat >"$work/ci/gh" <<'GH'
#!/usr/bin/env bash
# gh api PATH --jq FILTER
case "$2" in
    */workflows/ci.yml/runs\?head_sha=abc\&event=push\&branch=main\&*) file=runs ;;
    */actions/runs/*/jobs\?*) file="${2%/jobs*}" file="${file##*/}" ;;
    *) exit 1 ;;
esac
jq -r "$4" "$(dirname -- "$0")/$file.json"
GH
chmod +x "$work/ci/gh"
asks_ci() { [[ -s "$work/passed.sh" ]] && PATH="$work/ci:$PATH" GH_REPO=o/r GITHUB_SHA=abc bash -e "$work/passed.sh"; }
ci_result() { # [CONCLUSION-OF-EACH-RUN...]: whether the step lets the commit be published
    local conclusion id=0 ids=()
    for conclusion; do
        id=$((id + 1))
        ids+=("{\"id\":$id}")
        echo "{\"jobs\":[{\"name\":\"Coverage\",\"conclusion\":\"success\"},{\"name\":\"CI passed\",\"conclusion\":\"$conclusion\"}]}" \
            >"$work/ci/$id.json"
    done
    (IFS=,; echo "{\"workflow_runs\":[${ids[*]}]}" >"$work/ci/runs.json")
    asks_ci
}
refused_by_ci() { ! ci_result "$@"; }
check "a release of a commit that the CI passed goes on" ci_result success
check "  also if another run of it failed" ci_result failure success
check "  but not if the CI failed" refused_by_ci failure
check "  or has not finished" refused_by_ci null
check "  or never ran" refused_by_ci
rm "$work/ci/runs.json"
check "  or cannot be asked" fails asks_ci

# The ruleset requires one job of ci.yml: it has to need all the others.
gate_needs_all() {
    local jobs needed
    # Any key two spaces in, however it is spelled: a job this misses is a job nobody requires.
    jobs="$(sed -n '/^jobs:/,$s/^  \([^ #][^:]*\):.*/\1/p' "$root/.github/workflows/ci.yml" | grep -vx passed | sort)"
    needed="$(sed -n '/^  passed:/,$s/^    needs: \[\(.*\)\]$/\1/p' "$root/.github/workflows/ci.yml" |
        tr -d ' ' | tr ',' '\n' | sort)"
    diff <(echo "$jobs") <(echo "$needed")
}
check "the required job of the CI needs every other" gate_needs_all
check "  and the ruleset requires it by its name" jq -e \
    'any(.rules[].parameters.required_status_checks[]?; .context == "CI passed")' \
    "$root/.github/rulesets/protect-main.json"

# The rulesets that the owner imports, and the owners of what is built and published.
ruleset() { jq -e "$2" "$root/.github/rulesets/$1.json"; }
check "release tags cannot be moved or deleted, by anybody" ruleset protect-tags \
    '.enforcement == "active" and .bypass_actors == [] and .conditions.ref_name.include == ["refs/tags/v*"] and
     ([.rules[].type] | contains(["deletion", "non_fast_forward", "update"]))'
check "  and only an admin creates one" ruleset protect-tag-creation \
    '.enforcement == "active" and .conditions.ref_name.include == ["refs/tags/v*"] and [.rules[].type] == ["creation"]'
check "the review rule is there, and off while there is one maintainer" ruleset protect-review \
    '.enforcement == "disabled" and .rules[0].parameters.require_code_owner_review'
owned() { for dir in .github engine packaging scripts; do grep -qE "^/$dir/ +@" "$root/.github/CODEOWNERS" || return; done; }
check "  with an owner for what builds and publishes" owned

# Releases build everything from scratch: every cache of the package is behind
# inputs.cache, and the release does not ask for it.
caches_are_optional() {
    awk '/^      - / { if (cached && !gated) bad = 1; cached = gated = 0 }
         /uses: (actions\/cache|Swatinem\/rust-cache)/ { cached = 1; seen = 1 }
         /^ *(- )?if: inputs\.cache( &&.*)?$/ { gated = 1 }
         /^  [^ #]/ { if (cached && !gated) bad = 1; cached = gated = 0 }
         END { exit !seen || bad || (cached && !gated) }' "$root/.github/workflows/package.yml"
}
check "every cache of the package is optional" caches_are_optional
check "  and a release uses none" fails grep -E '(^|[ {,])cache:' "$root/.github/workflows/release.yml"

# Nightlies and releases publish only what passed the Windows end-to-end test: it is
# a job of the package, it cannot be skipped, and publishing needs the package.
job_of() { sed -n "/^  $2:\$/,/^  [^ #]/p" "$root/.github/workflows/$1"; }
e2e_is_part_of_the_package() {
    local job
    job="$(job_of package.yml windows-e2e)"
    grep -q 'tests/windows-e2e.ps1 OpenVpn' <<<"$job" && grep -q 'tests/windows-e2e.ps1 WireGuard' <<<"$job" &&
        grep -qx '    needs: \[windows, windows-e2e-server\]' <<<"$job" &&
        ! grep -qE '^    if:|continue-on-error:' <<<"$job" &&
        grep -q 'windows-e2e.ps1 OpenVpnLifecycle ' <<<"$job" && grep -q 'windows-e2e.ps1 WireGuardLifecycle ' <<<"$job" &&
        # A skipped step fails nothing. The first steps that connect have no condition.
        # The others may only be skipped when the servers did not start, which fails
        # the job by itself, so that each still runs after another one failed.
        awk 'function done_step() { if ((first && cond) || (later && other)) bad = 1; first = later = cond = other = 0 }
             /^      - / { done_step() }
             /^ *(- )?if:/ { cond = 1
                 if ($0 !~ /^ *if: [$][{][{] !cancelled[(][)] && steps[.]server[.]outcome == .success. [}][}]$/) other = 1 }
             /windows-e2e[.]ps1 (Install|Server|OpenVpn) / { first = 1 }
             /windows-e2e[.]ps1 (WireGuard|OpenVpnLifecycle|WireGuardLifecycle) / { later = 1 }
             END { done_step(); exit bad }' <<<"$job"
}
publishing_needs_the_package() { # WORKFLOW
    local job
    job="$(job_of "$1" publish)"
    grep -qx '    needs: \[security, package\]' <<<"$job" && ! grep -qE '^    if:' <<<"$job" &&
        grep -qx '    uses: ./.github/workflows/package.yml' <<<"$(job_of "$1" package)"
}
check "the Windows end-to-end test is part of the package" e2e_is_part_of_the_package
check "  which a release needs before it publishes" publishing_needs_the_package release.yml
check "  and a nightly, too" publishing_needs_the_package nightly.yml
release_is_gated() {
    local job
    job="$(job_of release.yml publish)"
    grep -qx '    environment: release' <<<"$job" &&
        # The question comes before anything is published, and its step has no condition.
        awk '/- name: The CI must have passed for this commit/ { asked = NR }
             /gh release create/ { published = NR }
             /^ *(- )?(if|continue-on-error):/ { skippable = 1 }
             END { exit !asked || !published || asked > published || skippable }' <<<"$job"
}
check "a release waits in its environment and asks for the CI first" release_is_gated

# The Windows portable version is built and tried, but not published: publishing takes
# what the package uploads, and that is not where the ZIP goes.
portable_stays_out() {
    grep -qx 'portable_out=dist/windows-portable .*' "$root/scripts/package-windows.sh" &&
        grep -qF -- '-cf "$name-portable.zip"' "$root/scripts/package-windows.sh" &&
        grep -qF '(cd "$portable_out" && ' "$root/scripts/package-windows.sh" &&
        grep -qF 'tests/windows-portable.ps1 (Get-ChildItem dist/windows-portable/' "$root/.github/workflows/package.yml" &&
        ! grep -E '^ +path: .*(portable|dist/?$)' "$root/.github/workflows/package.yml" &&
        ! grep -i portable "$root"/.github/workflows/{release,nightly,attest}.yml
}
check "the portable version is tried but not published" portable_stays_out

# A name made without all the versions would let an engine be reused that other tools built.
mkdir "$work/tools"
for tool in g++ cmake ninja rpm; do printf '#!/bin/sh\necho "$0 1.0"\n' >"$work/tools/$tool"; done
chmod +x "$work/tools"/*
check "the engine's tools have a name" env PATH="$work/tools:$PATH" scripts/engine-toolchain.sh fedora
printf '#!/bin/sh\necho "package gcc is not installed"\nexit 1\n' >"$work/tools/rpm"
check "  but none if one cannot be asked" fails env PATH="$work/tools:$PATH" scripts/engine-toolchain.sh fedora

# The pre-push hook, on the copy, with a stand-in for what it runs. Git sets GIT_DIR for
# a hook in a worktree; with it, the checks would commit to the repository pushed from.
printf '#!/bin/sh\ntest -z "${GIT_DIR+set}"\n' >scripts/ci.sh
check "the pre-push hook keeps GIT_DIR from the checks" env GIT_DIR="$PWD/.git" .githooks/pre-push </dev/null

echo "RESULT release-scripts: $failed failed"
((failed == 0))
