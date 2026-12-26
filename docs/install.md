# Installing syslog2cef

## Python package

```bash
pip install syslog2cef
```

> **Naming.** The project, this repository, the PyPI distribution and the
> RPM/DEB/APK packages are all `syslog2cef`. The command you run and the
> Python package you import are `syslogcef`, unchanged — as are the config
> paths (`/etc/syslogcef/`), the systemd units and the log directory, so
> upgrading from an earlier release needs no changes. The `syslogcef` name
> on PyPI belongs to an unrelated project, which is why the distribution
> has always been `syslog2cef`.

## From source

```bash
git clone https://github.com/allamiro/syslog2cef.git
cd syslog2cef
pip install .
```

## Release files

The [GitHub releases page](https://github.com/allamiro/syslog2cef/releases) also
provides, for every version:

- An RPM package for every RPM distribution with Python 3.9 or later
  (`syslog2cef-X.Y.Z-1.any.noarch.rpm`): RHEL, AlmaLinux, Rocky and Oracle Linux
  8 to 10, Amazon Linux 2023, Fedora and openSUSE. Install it with
  `sudo dnf install ./syslog2cef-X.Y.Z-1.any.noarch.rpm`, or on openSUSE with
  `sudo zypper install`. RHEL 8 has Python 3.6 by default; a newer one is
  installed beside it. Amazon Linux 2 has none that is new enough.
- An RPM package for one Fedora release (`fcNN` in its name), both with a
  systemd service — see
  [Running as a Service](usage.md#running-as-a-service).
- A Debian package (`syslog2cef_X.Y.Z-1_all.deb`) with the same systemd
  service: `sudo apt install ./syslog2cef_X.Y.Z-1_all.deb`.
- An Alpine APK with an OpenRC service:
  `apk add --allow-untrusted syslog2cef-X.Y.Z-r0.apk` (or install the
  signing key from [packaging/apk/syslogcef.rsa.pub](../packaging/apk/syslogcef.rsa.pub)
  into `/etc/apk/keys/` first to verify).
- A standalone executable (`syslog2cef-X.Y.Z.pyz`) that runs on any system
  with Python 3.9+: `chmod +x syslog2cef-X.Y.Z.pyz && ./syslog2cef-X.Y.Z.pyz`.
- A source zip and sdist/wheel files.

## Container

A multi-arch (amd64/arm64) container image is published to GitHub
Container Registry on each release:

```bash
docker run -i ghcr.io/allamiro/syslog2cef < /var/log/syslog
```

Releases before 0.4.1 published the image as `ghcr.io/allamiro/syslogcef`;
that name is retired, so pull `ghcr.io/allamiro/syslog2cef` instead.

## Homebrew

On macOS and Linux:

```bash
brew install allamiro/tap/syslog2cef
```

To use the short name, add the tap once:

```bash
brew tap allamiro/tap
brew trust --tap allamiro/tap
brew install syslog2cef
```

The [tap](https://github.com/allamiro/homebrew-tap) follows the releases on PyPI
within a few hours, after installing and testing each one on macOS and Linux.
The formula installs the command only, without a service.

## COPR repository

Fedora, RHEL/Alma/Rocky 9 and 10, and CentOS Stream users can install
from the [COPR repository](https://copr.fedorainfracloud.org/coprs/allamiro/syslogcef/),
which has every release:

```bash
sudo dnf copr enable allamiro/syslogcef
sudo dnf install syslog2cef
```

The COPR project keeps its original name (`allamiro/syslogcef`) so that
already-enabled repositories keep working; the package it builds is
`syslog2cef`.

## Signatures

Every release asset is listed in a signed `SHA256SUMS` file. The RPMs
carry an embedded `rpmsign` signature (verify with `rpm --checksig`)
rather than a detached one; every other asset ships with a detached GPG
signature (`.asc`). The public key is committed at
[packaging/rpm/RPM-GPG-KEY-syslogcef](../packaging/rpm/RPM-GPG-KEY-syslogcef).
