# Releasing

Releases are driven by version tags. Pushing a tag `vX.Y.Z` runs the
release workflow ([.github/workflows/release.yml](.github/workflows/release.yml)),
which:

1. Runs the test suite, then builds the sdist and wheel.
2. Builds a noarch RPM (with the systemd service and configuration file)
   in a Fedora container from [packaging/rpm/syslog2cef.spec](packaging/rpm/syslog2cef.spec).
   It works on that Fedora release only, so the same job also builds
   `syslog2cef-X.Y.Z-1.any.noarch.rpm` from
   [packaging/rpm-any/](packaging/rpm-any/) for all RPM distributions. It
   contains the standalone program; CI installs it on ten distributions. The
   install commands at the top of the release page are in
   [.github/release-install.md](.github/release-install.md).
3. Builds a standalone executable zipapp (`syslog2cef-X.Y.Z.pyz`), a
   Debian package via [packaging/debian/build-deb.sh](packaging/debian/build-deb.sh),
   and a source zip from `git archive`.
4. Builds an Alpine APK with an OpenRC service in an Alpine container
   from [packaging/apk/APKBUILD](packaging/apk/APKBUILD), signed with the
   abuild RSA key (`ABUILD_PRIVATE_KEY` secret; public key committed at
   packaging/apk/syslogcef.rsa.pub).
5. GPG-signs all artifacts when signing secrets are configured (detached
   `.asc` signatures for everything, `rpmsign` for the RPMs) and signs
   the `SHA256SUMS` file.
6. Pushes the multi-arch container image to
   `ghcr.io/allamiro/syslog2cef` (version tag and `latest`), only after
   all of the builds above have passed.
7. Creates a GitHub Release with generated notes and all of the above.
8. Publishes the sdist and wheel to PyPI.

## Cutting a Release

```bash
# 1. Update the version in pyproject.toml and packaging/rpm/syslog2cef.spec,
#    and version/date-released in CITATION.cff (plus the README BibTeX),
#    and __version__ in syslogcef/_version.py and the .TH line of
#    packaging/rpm/syslogcef.1 (tests check both match), and a new entry in
#    packaging/debian/official/debian/changelog (a test checks its version)
# 2. Move the Unreleased section of CHANGELOG.md under the new version
# 3. Commit via a PR, then tag the merge commit on main:
git checkout main && git pull
git tag -a vX.Y.Z -m "syslog2cef X.Y.Z"
git push origin vX.Y.Z
```

The workflow does the rest. (The RPM spec version is also synced from the
tag automatically at build time.)

Independently of the release workflow, the
[COPR project](https://copr.fedorainfracloud.org/coprs/allamiro/syslogcef/)
rebuilds the package for Fedora, EPEL 9/10, and CentOS Stream 9/10 on every
push to `main` (a GitHub webhook, package source: this repository,
`packaging/rpm/syslog2cef.spec`, rpkg method). Those builds generate the
source tarball from the git checkout ([packaging/rpm/rpkg.macros](packaging/rpm/rpkg.macros)),
so they do not wait for the sdist to reach PyPI; nothing needs to be triggered
by hand. A push after a release packages the tag of that release again, never
the unreleased commits. While a version has no tag, the pushed commit is
packaged, so tag the merge commit of the version bump right away.

The [Homebrew tap](https://github.com/allamiro/homebrew-tap) looks for a new
release on PyPI every four hours, installs and tests it on macOS and Linux, and
then changes its formula. To skip the wait, start its workflow "Formula" by hand.

## One-Time Setup

### PyPI publishing

The publish job supports two methods; it picks automatically:

1. `PYPI_API_TOKEN` repository secret, if present — an API token created
   on pypi.org (Account settings -> API tokens). Simplest to start with.
2. Trusted publishing (OIDC, no token), used when the secret is absent.
   On pypi.org, under the project (or as a pending publisher for the
   first release): Publishing -> Add a new publisher with PyPI project
   name `syslog2cef`, owner `allamiro`, repository `syslog2cef`,
   workflow `release.yml`, environment `pypi`.

Note: the project, repository, PyPI distribution and OS packages are all
`syslog2cef`. The command and the importable Python package remain
`syslogcef`, as do the config paths and unit names, so an existing install
upgrades in place. The `syslogcef` name on PyPI belongs to an unrelated
project, which is why the distribution has always been `syslog2cef`.

The GPG key UID still reads "syslogcef release signing" and the key files
keep their names (`RPM-GPG-KEY-syslogcef`, `packaging/apk/syslogcef.rsa.pub`):
renaming them would invalidate verification for anyone who has already
imported them.

The GitHub environment named `pypi` already exists in the repository
settings. Once either method is configured, every new tag publishes
automatically.

### Artifact signing

Signing is already configured: the `GPG_PRIVATE_KEY` and
`GPG_PASSPHRASE` repository secrets hold the release signing key

    Tamir Suliman (syslogcef release signing) <allamiro@gmail.com>
    Fingerprint: 3600 2DEB FA3B FAE6 8CE0  0D92 D86C D1CD 2AD1 9481

The workflow produces detached `.asc` signatures for the sdist and
wheel and signs the RPMs with `rpmsign`. If the secrets are ever
removed, the workflow skips signing and still releases unsigned
artifacts with checksums.

The public key is committed at
[packaging/rpm/RPM-GPG-KEY-syslogcef](packaging/rpm/RPM-GPG-KEY-syslogcef).
Users verify with:

```bash
gpg --import RPM-GPG-KEY-syslogcef
gpg --verify syslog2cef-X.Y.Z.tar.gz.asc syslog2cef-X.Y.Z.tar.gz
rpm --import RPM-GPG-KEY-syslogcef && rpm --checksig syslog2cef-X.Y.Z-1.fc*.noarch.rpm
```

A backup of the private key and passphrase is stored offline by the
maintainer; it is not in the repository.

## Fedora Packaging

Getting `syslog2cef` into the official Fedora repositories is tracked in
issue #68. What runs on its own and what needs the maintainer:

| Step | How |
|---|---|
| Fedora build, `%check` and `rpmlint` on every pull request | CI job `rpm` (`packaging/rpm/build-rpm.sh` in `fedora:44`) |
| The same build and lint for every release, producing the SRPM a reviewer downloads | release job `Build RPM` (same script) |
| Test RPM builds on every pull request for all Fedora releases and EPEL 9/10 | Packit `copr_build` (needs the Packit GitHub App installed) |
| Posting each release's Spec and SRPM URLs to the review request | release step `Update the Fedora review request` (opt-in, below) |
| After approval: dist-git pull request, Koji build and Bodhi update for each release | Packit `propose_downstream`, `koji_build`, `bodhi_update` |
| Fedora account, sponsorship, filing the first Review Request bug | the maintainer, once |

`rpmlint` runs with `--strict`, so any warning fails the build. The
reviewed false positives are listed, with reasons, in
[packaging/rpm/syslog2cef.rpmlintrc](packaging/rpm/syslog2cef.rpmlintrc);
add a filter there only for a finding that a Fedora reviewer would also
waive.

### Review request updates (opt-in)

1. In Bugzilla (bugzilla.redhat.com > Preferences > API Keys), create an
   API key and save it as the repository secret `BUGZILLA_API_KEY`.
2. Set the repository variable `FEDORA_REVIEW_BUG` to the Review Request
   bug number.

Each release then comments on that bug with the new Spec URL and SRPM
URL, which also makes the Fedora Review Service re-run its automated
review. Delete the variable once the package is approved.

### Packit

[.packit.yaml](.packit.yaml) is inert until the
[Packit GitHub App](https://github.com/marketplace/packit-as-a-service)
is installed on the repository. After installation, pull requests get
COPR test builds. After the package is approved and its dist-git
repository exists, each GitHub release opens a dist-git pull request,
and merging it builds in Koji and files the Bodhi update. The COPR
project `allamiro/syslogcef` keeps building every push to `main`
independently.
