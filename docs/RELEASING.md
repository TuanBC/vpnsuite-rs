# Releasing

| | Nightly | Release |
| :--- | :--- | :--- |
| Starts | Every night, if `main` changed; or **Actions → Nightly → Run workflow** | When a tag `v1.2.3` is pushed |
| Tag | `nightly-20270131-abc1234`, a new one each time; the newest 7 stay | `v1.2.3`, for good |
| Package version | `0.1.0~nightly20270131.abc1234` | `0.1.0` |
| GitHub shows it as | Pre-release | Latest. `v1.2.3-rc.1` is a pre-release |
| Checks | Tests | Tests, all security checks, and the tag must match `Cargo.toml` and be on `main` |

Both contain the `.deb`, an SBOM (the list of everything inside) and `SHA256SUMS`. Nightlies also contain the Windows
installer (`-setup.exe`) and the portable version (`-portable.zip`). Releases do not yet, because the Windows version has
not yet been tried with a VPN server on Windows; the files of every run are in its artifact `windows`. To change that, download that artifact in
`release.yml` as `nightly.yml` does.

## Make a release

```bash
scripts/release.sh prepare 0.2.0
```

Push the branch, open a pull request and merge it. Then, on the updated `main`:

```bash
scripts/release.sh tag
```

The rest is automatic. If a check fails, nothing is published: fix it on `main` and release the next number. Do not move a
tag that people may have used.

Choose the number by what changes for users: `0.1.1` for fixes, `0.2.0` for new features or changed behaviour.

## Without GitHub Actions

`scripts/ci.sh` does everything the workflows do, on your computer and for free, and leaves the files in `dist/release`:

```bash
scripts/ci.sh
gh release create v0.2.0 --verify-tag --draft --generate-notes dist/release/*
```

Look at the draft on GitHub, then publish it there.

The Windows files: `scripts/package-windows.sh`, only on Windows, into `dist/release-windows`. Programs
cross-compiled on Linux crashed there. They are not signed, so Windows warns
about an unknown publisher; that takes a code-signing certificate.

## Why it works this way

- **Nightlies get dated tags, not one moving `nightly` tag.** GitHub's immutable releases do not allow a tag to be used
  again, and a moving tag makes it impossible to say which build somebody has.
- **Build and publish are separate jobs.** The build runs all our code and dependencies but cannot write to the repository.
  The publishing job can write, but runs none of that code.
- **No caches in packaging**, so that a poisoned cache cannot reach a release.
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

Not done yet: an APT repository, so that installed copies update by themselves, and a signing key for it.
