<h1 align="center">syslog2cef</h1>

<p align="center">
  Turn syslog from firewalls, servers and cloud services into CEF,
  the event format that ArcSight and other SIEMs read.
</p>

<p align="center">
  <a href="https://github.com/allamiro/syslog2cef/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/allamiro/syslog2cef/ci.yml?branch=main&label=CI" alt="CI status"></a>
  <a href="https://pypi.org/project/syslog2cef/"><img src="https://img.shields.io/pypi/v/syslog2cef" alt="PyPI version"></a>
  <a href="https://pypi.org/project/syslog2cef/"><img src="https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Fallamiro%2Fsyslog2cef%2Fmain%2Fpyproject.toml" alt="Python 3.9 or later"></a>
  <a href="https://copr.fedorainfracloud.org/coprs/allamiro/syslogcef/"><img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fcopr.fedorainfracloud.org%2Fapi_3%2Fpackage%3Fownername%3Dallamiro%26projectname%3Dsyslogcef%26packagename%3Dsyslogcef%26with_latest_build%3DTrue&amp;query=%24.builds.latest.state&amp;label=COPR&amp;color=informational" alt="COPR build status"></a>
  <a href="https://github.com/allamiro/syslog2cef/pkgs/container/syslog2cef"><img src="https://img.shields.io/badge/container-ghcr.io-blue?logo=docker" alt="Container image on ghcr.io"></a>
  <a href="https://github.com/allamiro/syslog2cef/blob/main/LICENSE"><img src="https://img.shields.io/github/license/allamiro/syslog2cef" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#first-conversion">First conversion</a> ·
  <a href="#what-it-recognizes">Devices</a> ·
  <a href="#run-it">Run it</a> ·
  <a href="#add-your-own-format">Your own format</a> ·
  <a href="#guides">Guides</a>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/demo-small.svg">
    <img src="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/demo.svg" alt="Three log lines arrive, from a Cisco ASA firewall, a Linux login and a FortiGate firewall, and each one becomes a CEF record with the addresses, ports, user and verdict in named fields" width="100%">
  </picture>
</p>

## Install

```bash
pip install syslog2cef     # Python 3.9 or later
```

Or as a package for your system:

| System | Command |
| --- | --- |
| [Container](https://github.com/allamiro/syslog2cef/pkgs/container/syslog2cef), Intel and ARM | `docker pull ghcr.io/allamiro/syslog2cef` |
| macOS and Linux ([Homebrew](https://github.com/allamiro/homebrew-tap)) | `brew install allamiro/tap/syslog2cef` |
| Fedora, CentOS Stream, RHEL, AlmaLinux and Rocky 9 and 10 ([COPR](https://copr.fedorainfracloud.org/coprs/allamiro/syslogcef/)) | `sudo dnf copr enable allamiro/syslogcef`<br>`sudo dnf install syslog2cef` |
| RHEL 8 and its rebuilds, Amazon Linux 2023, openSUSE, any RPM system with Python 3.9 or later ([download the `.any.noarch.rpm`](https://github.com/allamiro/syslog2cef/releases/latest)) | `sudo dnf install ./syslog2cef-*.any.noarch.rpm` |
| Debian, Ubuntu ([download the `.deb`](https://github.com/allamiro/syslog2cef/releases/latest)) | `sudo apt install ./syslog2cef_*_all.deb` |
| Alpine ([download the `.apk`](https://github.com/allamiro/syslog2cef/releases/latest)) | `apk add --allow-untrusted ./syslog2cef-*.apk` |
| One file, nothing to install ([download the `.pyz`](https://github.com/allamiro/syslog2cef/releases/latest)) | `python3 syslog2cef-*.pyz` |

The package is called `syslog2cef`; the command and the Python module are called
`syslogcef`. The release files are signed: check the RPM with `rpm --checksig`
and the others with their `.asc` file. The [installation guide](https://github.com/allamiro/syslog2cef/blob/main/docs/install.md)
has the key and every other detail.

## First conversion

```bash
echo '<38>Dec 24 10:11:14 web1 sshd[2214]: Failed password for root from 203.0.113.9 port 52144 ssh2' \
  | syslogcef
```

The record, with line breaks added for reading:

```text
CEF:0|Linux|Syslog|auto|linux.syslog|Failed password for root from 203.0.113.9 port 52144 ssh2|2|
  msg=Failed password for root from 203.0.113.9 port 52144 ssh2
  shost=web1 rt=1798107074000 sproc=sshd dvcpid=2214
  act=denied src=203.0.113.9 spt=52144 duser=root
  cs1Label=rawEvent cs1=<38>Dec 24 10:11:14 web1 sshd[2214]: Failed password for ...
```

No setup is needed: the log format, the vendor and the product are detected for
each line.

## Features

| It | How |
| --- | --- |
| **Detects the format** | RFC 3164, RFC 5424 with structured data, rsyslog JSON and files, systemd journal exports, Cisco console lines, ISO timestamps, `key=value`, and the headers of Meraki and NetScaler. Unknown layouts are learned from the lines. |
| **Names the device** | More than 100 products get their own vendor, product and event ID. |
| **Fills the fields** | Addresses, ports, protocol, action, interfaces, NAT addresses, users and commands are also taken out of plain sentences, such as those of Cisco ASA, sshd, sudo and iptables. |
| **Keeps CEF and LEEF** | A record inside a syslog message keeps the header of its vendor and is corrected where it breaks the format. |
| **Learns your formats** | A small JSON file describes a new log format or changes the output. No code needed. |
| **Receives and forwards** | Reads files, growing files, standard input, UDP, TCP and TLS. Sends to UDP, TCP, TLS or Kafka, with a rate limit if you want one. |
| **Checks the result** | `--validate` and `--strict` compare each value with the ArcSight field dictionary. |
| **Expects hostile logs** | Log text cannot forge a field or split a record, and a broken line never stops the stream. |
| **Stays small** | Python standard library only. `--multiprocess` uses more processor cores for large files. |

## What it recognizes

| Area | Products |
| --- | --- |
| **Firewalls** | Cisco ASA and FTD, Palo Alto PAN-OS, Fortinet FortiGate, Check Point, Juniper SRX and NetScreen, Sophos XG, SonicWall, WatchGuard, pfSense and OPNsense, Stormshield, Arista NG, Azure Firewall |
| **Network** | Cisco IOS and Meraki, HPE Aruba CX, MikroTik, Infoblox, Snort, Suricata, Zeek, Vectra, Stealthwatch, Claroty, Nozomi |
| **Web, proxy and DNS** | F5 BIG-IP, Citrix NetScaler, Cloudflare, Zscaler, Netskope, Squid, Blue Coat, Apache, IIS, ModSecurity, Barracuda, Envoy, Umbrella, CoreDNS, Unbound |
| **Cloud and containers** | AWS, Google Cloud, Azure networks, Kubernetes, Falco, Wiz, Snowflake |
| **Identity** | Entra ID, Okta, Cisco ISE and Duo, Ping Identity, CyberArk, Keycloak, authentik, HashiCorp Vault, Teleport, LastPass |
| **Endpoints** | Microsoft Defender, CrowdStrike, SentinelOne, Cortex XDR, Carbon Black, Symantec, Trellix, Trend Micro, ESET, Jamf, Tanium, osquery |
| **Mail and work** | Exchange, Proofpoint, Mimecast, Cisco Secure Email, Google Workspace, Slack, Atlassian, GitHub, GitLab, Box |
| **Servers and databases** | Linux, Windows events, VMware ESXi and vCenter, MySQL and MariaDB, PostgreSQL, SQL Server, MongoDB, Veeam, QNAP |

This is a selection. [Devices and their fields](https://github.com/allamiro/syslog2cef/blob/main/docs/devices.md) lists every
product and what is read from it. JSON messages of other products are read too,
when they use common field names.

## Run it

Each picture shows a command and what it prints. The commands below it are for
copying.

### A line from a pipe

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/pipe-small.svg">
    <img src="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/pipe.svg" alt="The last line of /var/log/secure, a refused login, is piped into syslogcef, which prints one CEF record with the address, port, user and verdict in named fields" width="100%">
  </picture>
</p>

```bash
tail -n 1 /var/log/secure | syslogcef
syslogcef < /var/log/messages > events.cef
```

### Whole files

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/files-small.svg">
    <img src="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/files.svg" alt="syslogcef converts two log files into events.cef and, with --stats, reports four lines and the parser that recognized each" width="100%">
  </picture>
</p>

```bash
syslogcef /var/log/secure /var/log/firewall.log --output events.cef --stats

# Large files, on four processor cores
syslogcef big.log --output events.cef --multiprocess --pool-size 4
```

### Files that grow

With `--tail`, syslogcef follows files the way `tail -f` does: a line becomes a
record as soon as a device writes it. The first window shows the logs, the
second what syslogcef prints.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/follow-small.svg">
    <img src="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/follow.svg" alt="tail -f shows three lines as they are written to two log files: a refused Linux login, a connection denied by a Cisco ASA firewall and a FortiGate traffic log. syslogcef --tail follows the same files and prints each line as a CEF record a moment later" width="100%">
  </picture>
</p>

```bash
syslogcef --tail /var/log/secure /var/log/firewall.log

# Keep the records in a file
syslogcef --tail /var/log/secure --append --output /var/log/syslogcef/events.cef
```

With `--send`, the records go to a SIEM instead of the terminal. Over TCP or
UDP:

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/follow-tcp-small.svg">
    <img src="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/follow-tcp.svg" alt="A refused login is written to /var/log/secure. syslogcef --tail reads the line and sends it as a CEF record over TCP, port 514, to a SIEM" width="100%">
  </picture>
</p>

```bash
syslogcef --tail /var/log/secure --send tcp://siem.example.com:514
syslogcef --tail /var/log/secure --send udp://siem.example.com:514
```

Encrypted, over TLS (version 0.13.0 or newer):

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/follow-tls-small.svg">
    <img src="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/follow-tls.svg" alt="A Cisco ASA firewall writes a denied connection to /var/log/firewall.log. syslogcef --tail reads the line and sends it as a CEF record over TLS, port 6514, to a SIEM, which it verifies with ca-chain.pem" width="100%">
  </picture>
</p>

```bash
syslogcef --tail /var/log/firewall.log \
  --send tls://siem.example.com:6514 --send-ca ca-chain.pem
```

To a Kafka topic:

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/follow-kafka-small.svg">
    <img src="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/follow-kafka.svg" alt="A FortiGate firewall writes a traffic log to /var/log/firewall.log. syslogcef --tail reads the line and publishes it as a CEF record to the Kafka topic cef" width="100%">
  </picture>
</p>

```bash
pip install 'syslog2cef[kafka]'
syslogcef --tail /var/log/firewall.log --send kafka://broker.example.com:9092/cef
```

### From the network to a SIEM

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/network-small.svg">
    <img src="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/network.svg" alt="A FortiGate firewall sends a log line over UDP port 514, syslogcef receives it and forwards the CEF record over TLS port 6514 to a SIEM" width="100%">
  </picture>
</p>

```bash
# UDP in, TCP out
syslogcef --listen udp:514 --allow-from 192.0.2.0/24 --send tcp://siem.example.com:514

# TCP in, a file and UDP out, at most 5,000 records per second
syslogcef --listen tcp:5514 --append --output events.cef \
  --send udp://siem.example.com:514 --eps 5000

# TLS in and out, verified with your own certificates
syslogcef --listen tls:6514 \
  --listen-cert receiver.pem --listen-key receiver.key --listen-ca ca-chain.pem \
  --send tls://siem.example.com:6514 --send-ca siem-ca-chain.pem
```

TLS needs version 0.13.0 or newer.
[Encrypted connections](https://github.com/allamiro/syslog2cef/blob/main/docs/usage.md#encrypted-connections-tls)
explains the certificates and how much is verified.

### In a container

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/container-small.svg">
    <img src="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/container.svg" alt="A line is piped into docker run with the syslog2cef image, which prints the same CEF record" width="100%">
  </picture>
</p>

```bash
tail -n 1 /var/log/secure | docker run --rm -i ghcr.io/allamiro/syslog2cef

# Files of the host. Log files are often readable by root only.
docker run --rm --user root -v /var/log:/logs:ro \
  ghcr.io/allamiro/syslog2cef /logs/secure

# A receiver that forwards
docker run -d --name syslogcef -p 514:514/udp ghcr.io/allamiro/syslog2cef \
  --listen udp:514 --send tcp://siem.example.com:514
```

### How a line was read

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/explain-small.svg">
    <img src="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/pictures/explain.svg" alt="With --explain, syslogcef names the parser and mapping it chose for a line, lists the fields it read, and prints the CEF record" width="100%">
  </picture>
</p>

```bash
syslogcef --explain < sample.log
```

### As a service

The packages install a service. Choose the input and the output in one file, then
start it:

```bash
sudo vi /etc/syslogcef/syslogcef.conf
sudo systemctl enable --now syslogcef
```

### From Python

One call converts one line:

```python
from syslogcef import convert_line

print(convert_line("<162>%ASA-2-106006: Deny inbound UDP from 198.51.100.7/5353 to 192.0.2.2/53"))
```

[Using syslogcef](https://github.com/allamiro/syslog2cef/blob/main/docs/usage.md) describes every option, several services side by
side, output files by date, the Python functions, and the MCP server for editors
and assistants.

## Add your own format

A pattern file teaches syslogcef a format it does not know. Name the fields in a
regex, or name the JSON keys, CSV columns or `key=value` pairs to read:

```json
{
  "patterns": [
    {
      "name": "door_access",
      "match": "msg",
      "vendor": "Acme",
      "product": "Door",
      "regex": "^door %{WORD:door} %{WORD:act} for %{USER:suser} from %{IP:src}",
      "examples": [
        {
          "line": "<38>Dec 24 10:11:14 gate1 acme: door north opened for alice from 192.0.2.30",
          "expect": {"act": "opened", "suser": "alice", "src": "192.0.2.30"}
        }
      ]
    }
  ]
}
```

```bash
syslogcef --patterns door.json --check-patterns   # run the examples
syslogcef --patterns door.json /var/log/doors     # convert
```

The [pattern file guide](https://github.com/allamiro/syslog2cef/blob/main/docs/patterns.md) goes through it step by step, and
[examples/patterns/](https://github.com/allamiro/syslog2cef/tree/main/examples/patterns/) has files to start from. If the
product is a common one, [contribute the file](https://github.com/allamiro/syslog2cef/blob/main/CONTRIBUTING.md#adding-a-device-or-log-format).

## Guides

| I want to | Read |
| --- | --- |
| Install a package, or check its signature | [Installation](https://github.com/allamiro/syslog2cef/blob/main/docs/install.md) |
| Look up an option, or run it as a service | [Using syslogcef](https://github.com/allamiro/syslog2cef/blob/main/docs/usage.md) |
| See which fields a device fills | [Devices and their fields](https://github.com/allamiro/syslog2cef/blob/main/docs/devices.md) |
| Teach it a new log format | [Pattern files](https://github.com/allamiro/syslog2cef/blob/main/docs/patterns.md) |
| Change the output, or rename fields | [Mapping files and field names](https://github.com/allamiro/syslog2cef/blob/main/docs/mappings.md) |
| Know what each CEF field means | [CEF fields](https://github.com/allamiro/syslog2cef/blob/main/docs/cef_fields.md) |
| Plan speed, limits and several streams | [Streams, speed and limits](https://github.com/allamiro/syslog2cef/blob/main/docs/capacity.md) |
| See what changed | [Changelog](https://github.com/allamiro/syslog2cef/blob/main/CHANGELOG.md) |

## Security

Log content is treated as untrusted input. Header and extension values are
escaped as the CEF specification says, and line breaks in header fields become
spaces. A log line therefore cannot forge or split a record. To report a vulnerability,
follow [SECURITY.md](https://github.com/allamiro/syslog2cef/blob/main/SECURITY.md) and please do not open a public issue.

## Development

<a href="https://pypistats.org/packages/syslog2cef"><img src="https://img.shields.io/pypi/dm/syslog2cef" alt="PyPI downloads per month"></a> <a href="https://github.com/allamiro/syslog2cef/actions/workflows/fuzz.yml"><img src="https://img.shields.io/github/actions/workflow/status/allamiro/syslog2cef/fuzz.yml?branch=main&label=deep%20fuzz" alt="Deep fuzz status"></a> <a href="https://github.com/astral-sh/ruff"><img src="https://img.shields.io/badge/lint-ruff-261230" alt="Linted with Ruff"></a> <a href="https://github.com/allamiro/syslog2cef/blob/main/CITATION.cff"><img src="https://img.shields.io/badge/cite-CITATION.cff-informational" alt="Citation file"></a>

```bash
git clone https://github.com/allamiro/syslog2cef.git
cd syslog2cef
python -m venv .venv
source .venv/bin/activate
pip install -e '.[test]'
pytest
```

Contributions are welcome: [CONTRIBUTING.md](https://github.com/allamiro/syslog2cef/blob/main/CONTRIBUTING.md) says how.

## Citation

If you use syslog2cef in research or published work, please cite it. The
metadata is in [CITATION.cff](https://github.com/allamiro/syslog2cef/blob/main/CITATION.cff), and GitHub's "Cite this
repository" button produces APA and BibTeX from it.

```bibtex
@software{suliman_syslog2cef,
  author  = {Suliman, Tamir},
  title   = {syslog2cef: Convert syslog to ArcSight Common Event Format (CEF)},
  version = {0.13.0},
  year    = {2026},
  url     = {https://github.com/allamiro/syslog2cef},
  license = {MIT}
}
```

## License

MIT — see [LICENSE](https://github.com/allamiro/syslog2cef/blob/main/LICENSE). Copyright (c) Tamir Suliman.
