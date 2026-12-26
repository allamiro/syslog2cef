## Install

| Where | Command |
|---|---|
| Python, any system | `pip install syslog2cef==VERSION` |
| [Container](https://github.com/allamiro/syslog2cef/pkgs/container/syslog2cef), amd64 and arm64 | `docker pull ghcr.io/allamiro/syslog2cef:VERSION` |
| macOS and Linux, with updates ([Homebrew](https://github.com/allamiro/homebrew-tap)) | `brew install allamiro/tap/syslog2cef` |
| Fedora, RHEL, AlmaLinux and Rocky 9 and 10, CentOS Stream, with updates ([COPR](https://copr.fedorainfracloud.org/coprs/allamiro/syslogcef/)) | `sudo dnf copr enable allamiro/syslogcef && sudo dnf install syslog2cef` |
| Any RPM distribution with Python 3.9+, also RHEL 8 and Amazon Linux 2023 | `sudo dnf install https://github.com/allamiro/syslog2cef/releases/download/vVERSION/syslog2cef-VERSION-1.any.noarch.rpm` |
| Debian, Ubuntu | Download the `.deb`, then `sudo apt install ./syslog2cef_VERSION-1_all.deb` |
| Alpine | Download the `.apk`, then `apk add --allow-untrusted ./syslog2cef-VERSION-r0.apk` |
| Any system with Python 3.9+, one file | Download the `.pyz` and run it |

All packages are for every processor type. `SHA256SUMS` lists the checksums, and the
[installation guide](https://github.com/allamiro/syslog2cef/blob/vVERSION/docs/install.md#signatures) says how to check the signatures.

