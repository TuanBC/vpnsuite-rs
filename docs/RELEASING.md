# Releasing

| | Nightly | Release |
| :--- | :--- | :--- |
| Starts | Every night, if `main` changed; or **Actions → Nightly → Run workflow** | When a tag `v1.2.3` is pushed |
| Tag | `nightly-20270131-abc1234`, a new one each time; the newest 7 stay | `v1.2.3`, for good |
| Package version | `0.1.0~nightly20270131.abc1234` | `0.1.0` |
| GitHub shows it as | Pre-release | Latest. `v1.2.3-rc.1` is a pre-release |
| Checks | The same | Tests, all security checks and a scan of what the files contain; the tag must also match `Cargo.toml` and be on `main`, and `CI passed` must have succeeded for that commit |
| Notes | A fixed text | The version's part of `CHANGELOG.md`, and how to install |

Both contain:

| File | |
| :--- | :--- |
| `vpnsuite_<version>_amd64.deb` | Ubuntu 24.04 |
| `vpnsuite_<version>_arm64.deb` | Ubuntu 24.04 on 64-bit ARM (experimental) |
| `vpnsuite-<version>-1.fc43.x86_64.rpm` | Fedora 43 (experimental) |
| `vpnsuite-<version>-setup.exe` | Windows installer, 64-bit (experimental) |
| `vpnsuite_<version>.cdx.json`, `…-arm64.cdx.json`, `…-fedora.cdx.json`, `vpnsuite-<version>-windows.cdx.json` | SBOMs: what is inside, including the C libraries and drivers |
| `SHA256SUMS`, `SHA256SUMS-arm64`, `SHA256SUMS-fedora`, `SHA256SUMS-windows` | Checksums of the files of each system |

A Windows portable ZIP is built and tried by the CI, but not published: in it, the engine that talks to VPN servers
and the app keep administrator rights.

For a release candidate `0.2.0-rc.1`, the Linux names say `0.2.0.rc.1` and the Windows names `0.2.0-rc.1`.

A release or nightly is only published if every job succeeded, the Windows ones included, and among them the end-to-end
test of the installer that is being published. Windows is marked experimental because
the CI only connects it to test servers on the same machine, with split tunnels over IPv4, and nobody has used it on their
own computer. The files are not signed, so Windows warns about an unknown publisher; that takes a code-signing certificate.
The end-to-end test downloads OpenVPN and QEMU from their projects' sites: while one of them cannot be reached, nothing
is published.

## Stored data

Profiles, the crash journal and the app's settings have a format number (`FORMAT` in `store.rs`, `journal.rs` and
`settings.rs`). Any change to what one of them stores, a new profile setting included, raises it, so that an older
version does not use data while ignoring a part of it. The `testdata/format-N` directory next to each crate holds an
example of every format ever released; keep them all, and add one with a new number. The tests read each one.

## Make a release

While working, write what changes for users under **Unreleased** in `CHANGELOG.md`, security fixes under **Security**.
`prepare` refuses to release without it, moves it under the new version, and it becomes the notes on GitHub. A release
candidate (`0.2.0-rc.1`) shows what is under Unreleased and leaves it there.

```bash
scripts/release.sh prepare 0.2.0
```

Push the branch, open a pull request and merge it. Then, on the updated `main`:

```bash
scripts/release.sh tag
```

The workflow builds and tests, then waits for approval in the `release` environment, and publishes only if `CI passed`
succeeded on `main` for the tagged commit. If the CI was still running then, use **Re-run failed jobs** once it has
passed. A later push to `main` cancels the CI of an earlier commit: run that again first. The built files are kept for
five days: after that, approving or re-running only the failed jobs finds nothing to publish, so use **Re-run all jobs**.
If a check fails, nothing is published: fix it on `main` and release the next number. Do not move a tag that people may
have used.

Choose the number by what changes for users: `0.1.1` for fixes, `0.2.0` for new features or changed behaviour.

## Without GitHub Actions

`scripts/ci.sh` does on your computer, for free, most of what the Linux jobs do, and leaves the files in `dist/release`.
For a release, give it a kernel, so that it also installs, upgrades and removes the package in a virtual machine:

```bash
scripts/fetch-test-kernel.sh target/kernel
KERNEL_DIR="$PWD/target/kernel" scripts/ci.sh
```

Read the `NOT CHECKED` lines at the end: what needs a tool or a login that is missing is left out. That is lintian, the
upgrade from the last release (`gh`), the `.rpm` (Docker, `tests/rpm/run.sh`), and the Windows engine under Wine. The ARM
package is only built by the CI. Nothing that runs on Windows is checked at all:
no tests of the Windows code, and nothing of the installer or the portable version. The package job's list of system
packages is in `.github/workflows/package.yml`.

On a release commit whose tag exists (`scripts/release.sh tag`):

```bash
scripts/release-notes.sh 0.2.0 >notes.md
gh release create v0.2.0 --verify-tag --draft --notes-file notes.md dist/release/* dist/release-fedora/*
```

Look at the draft on GitHub, then publish it there. The Windows files are built by `scripts/package-windows.sh`, only on
Windows, into `dist/release-windows`: programs cross-compiled on Linux crashed there. To publish them too, run
`tests/windows-package.ps1` there, copy the folder to the Linux computer, scan its SBOM with
`scripts/security-scan.sh sbom`, and add the files to the draft before you publish it. The portable ZIP that the script
leaves in `dist/windows-portable` is not for publishing.

## Provenance and SBOM attestations

Off by default. To turn them on, set the repository variable `ATTEST_BUILDS` to `true` (**Settings → Secrets and
variables → Actions → Variables**). Releases and nightlies then get, after publishing, a signed statement of the
workflow and commit that built each file, and one that ties each package to its SBOM (`.github/workflows/attest.yml`).
Consider before you do: it costs nothing, and does nothing in a private repository, but the
signing is done by the public Sigstore services, and what they record is public and cannot be removed. The rule in
`CLAUDE.md` that CI uses no attestations then no longer holds and needs changing.

To check a downloaded file with the GitHub CLI (it fetches the statements from GitHub):

```bash
repo=TuanBC/vpnsuite-rs
signer=$repo/.github/workflows/attest.yml
gh attestation verify vpnsuite_0.2.0_amd64.deb --repo "$repo" --signer-workflow "$signer" --source-ref refs/tags/v0.2.0
gh attestation verify vpnsuite_0.2.0_amd64.deb --repo "$repo" --signer-workflow "$signer" \
    --source-ref refs/tags/v0.2.0 --predicate-type https://cyclonedx.org/bom
```

For a nightly, use `--source-ref refs/heads/main`. Files published while the variable was not set have no statements;
verification of them fails, and `SHA256SUMS` is all there is.

## Reproducible builds

`scripts/reproduce.sh` builds the last commit twice, in two places, and compares the files byte for byte; the weekly run
of `watch.yml` does it for the `.deb` on Ubuntu. Times come from the commit (`SOURCE_DATE_EPOCH`), and the programs are
built without the paths of the build machine.

To rebuild a released file, check out its tag on the same system (Ubuntu 24.04 for the `.deb`) and run
`scripts/package.sh`; for a nightly, set `SOURCE_DATE_EPOCH` to a time on the day in its name and run
`scripts/package.sh nightly`. The result matches only with the same versions of the compiler and of the system packages,
which change over time: Rust is pinned, the C and C++ compiler and libraries are not. Time stamps also follow
`SOURCE_DATE_EPOCH`, so for a nightly they differ from the published file. Windows files are not reproducible.

## Watching what was published

`.github/workflows/watch.yml` runs every week. It reports, in an issue named "Updates and findings":

- newer versions of what scripts pin by hand (`scripts/check-updates.sh`): OpenVPN 3 Core, Wintun, wireguard-nt, Inno
  Setup, the scanners;
- vulnerabilities in OpenVPN 3 Core, and in what the newest release and nightly contain, by their SBOMs;
- findings of the slower tests: the end-to-end tests with a sanitized engine, and longer fuzzing;
- a `.deb` that two builds of the same commit make differently.

It adds a comment when a check fails or the list changes, because GitHub tells nobody about an edited text, and closes
the issue when there is nothing left.

Dependabot (`.github/dependabot.yml`) proposes updates of crates, actions, Rust, the vcpkg baseline and the scanners from
PyPI. A version update of a crate is meant to come as one pull request for both lock files, the product's and that of
`fuzz/` (security updates are not grouped this way); if the scan says that `fuzz/Cargo.lock` does not fit the manifests, run `scripts/update-locks.sh` on the branch and commit the result. A failed
scheduled nightly opens an issue of its own. GitHub stops scheduled workflows of a public repository after
60 days without activity; turn them on again under **Actions**.

## Why it works this way

- **Nightlies get dated tags, not one moving `nightly` tag.** GitHub's immutable releases do not allow a tag to be used
  again, and a moving tag makes it impossible to say which build somebody has.
- **Build and publish are separate jobs.** The build runs all our code and dependencies but cannot write to the repository.
  The publishing job can write, but runs none of that code.
- **No caches in a release**, so that a poisoned cache cannot reach one. The CI and nightlies do keep what did not
  change: the Rust dependencies (for the `.rpm`, cargo's whole build directory), the C libraries of the Windows engine,
  and the built engine itself. A built engine is used again only while its sources, its build script and the tools that
  built it are the same. If a tool cannot be asked for its version, the job fails. For the `.rpm`, these are the
  compiler and libraries inside the Fedora image, which the CI builds first and asks (`tests/rpm/run.sh toolchain`). A
  scheduled nightly reads only caches that runs on `main` saved, not those of pull requests, but it is still not built
  from scratch.
- **The tested files are the released files.** The package is built first and the tests run on those programs.
- **`~` and `+` in versions** make `apt` sort a nightly below the release it leads up to and above the one it follows.

## What it costs

Nothing, within limits. Every tool is free and open source. GitHub's own machines are free without limit for public
repositories. A private one has a monthly allowance of minutes, after which jobs stop until the next month, or cost money if
a payment method and budget are set. To save minutes, the workflows run only for pull requests, `main`, tags and changed
nightlies.

## Settings to turn on, on GitHub

1. **Settings → General → Releases → Enable release immutability.** Published files and tags can then never be swapped.
2. **Settings → Rules → Rulesets → New ruleset → Import** `.github/rulesets/protect-main.json`, and the same with
   `protect-tags.json`, so that release tags cannot be moved or deleted. Private repositories need GitHub Pro for this.
   `protect-main.json` requires two checks: `CI passed`, which succeeds only if every job of `ci.yml` did, and
   `Open-source scanners`. A ruleset imported earlier does not change with the file: edit or import it again, and do so
   only once `CI passed` is on `main`, or open pull requests wait for a check that never comes.
   Import two more in the same way:
   - `protect-tag-creation.json`: only somebody with the admin role can create a `v*` tag, and so start a release. It is
     a ruleset of its own, so that this role cannot also move or delete one.
   - `protect-review.json`: changes to `.github/`, `engine/`, `packaging/` and `scripts/` need the review of their owner
     in `.github/CODEOWNERS`. It is imported **disabled**. Enable it only once a second person with write access is named
     there: nobody can approve their own pull request, so with one maintainer it would block every merge.
3. **Settings → Advanced Security:** turn on **Private vulnerability reporting** (the way that
   [SECURITY.md](../SECURITY.md) names), **Secret scanning** with **Push protection**, and **Dependabot alerts**, to hear of
   vulnerable crates between the weekly runs. Then check with a second account that it can file a report.
4. **Settings → Environments → New environment**, named `release`: add yourself as **Required reviewer** (leave
   "Prevent self-review" off while there is one maintainer), and under **Deployment branches and tags** allow only tags
   matching `v*`. GitHub creates a missing environment by itself, **without** any protection.
5. **Your account → Settings → Password and authentication:** two-factor authentication with a hardware security key.

Not done yet: an APT repository, so that installed copies update by themselves, and a signing key for it.
