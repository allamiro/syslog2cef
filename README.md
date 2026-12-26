<p align="center">
  <img src="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/logo.svg" alt="syslog2cef logo" width="540">
</p>

<p align="center">
  <a href="https://github.com/allamiro/syslog2cef/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/allamiro/syslog2cef/ci.yml?branch=main&label=CI" alt="CI status"></a>
  <a href="https://pypi.org/project/syslog2cef/"><img src="https://img.shields.io/pypi/v/syslog2cef" alt="PyPI version"></a>
  <a href="https://pypi.org/project/syslog2cef/"><img src="https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Fallamiro%2Fsyslog2cef%2Fmain%2Fpyproject.toml" alt="Python 3.9 or later"></a>
  <a href="https://pypistats.org/packages/syslog2cef"><img src="https://img.shields.io/pypi/dm/syslog2cef" alt="PyPI downloads per month"></a>
  <a href="https://copr.fedorainfracloud.org/coprs/allamiro/syslogcef/"><img src="https://copr.fedorainfracloud.org/coprs/allamiro/syslogcef/package/syslogcef/status_image/last_build.png" alt="COPR build status"></a>
  <a href="https://github.com/allamiro/syslog2cef/pkgs/container/syslog2cef"><img src="https://img.shields.io/badge/container-ghcr.io-blue?logo=docker" alt="Container image on ghcr.io"></a>
  <a href="https://github.com/allamiro/syslog2cef/actions/workflows/fuzz.yml"><img src="https://img.shields.io/github/actions/workflow/status/allamiro/syslog2cef/fuzz.yml?branch=main&label=deep%20fuzz" alt="Deep fuzz status"></a>
  <a href="https://github.com/astral-sh/ruff"><img src="https://img.shields.io/badge/lint-ruff-261230" alt="Linted with Ruff"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/allamiro/syslog2cef" alt="MIT license"></a>
  <a href="CITATION.cff"><img src="https://img.shields.io/badge/cite-CITATION.cff-informational" alt="Citation file"></a>
</p>

# syslog2cef

syslog2cef converts syslog events into ArcSight Common Event Format (CEF). It
is a small, dependency-free Python package with a command line interface,
built for feeding syslog data from network devices and Linux hosts into SIEM
platforms that consume CEF.

## Features

- Automatic detection and parsing of multiple syslog dialects:
  RFC3164 (BSD), RFC5424 (including structured data), rsyslog JSON and
  file formats, systemd journal exports (JSON, short, and ISO formats),
  Cisco console/buffer lines, ISO-timestamp syslog, key=value streams
  (Fortinet, Sophos), and the headers of Cisco Meraki and Citrix
  NetScaler. Unknown layouts are learned adaptively.
- Deterministic vendor/product mappings bundled for Cisco ASA, Cisco IOS,
  Palo Alto PAN-OS, Fortinet FortiGate, Check Point, Juniper SRX, Sophos XG
  Firewall, pfSense/OPNsense, F5 BIG-IP, VMware ESXi, SonicWall, WatchGuard,
  Cisco Meraki, Cisco ISE, Citrix NetScaler, MikroTik, Symantec Endpoint
  Protection, Microsoft Windows events, and generic Linux, with automatic
  mapping selection based on message content.
- Pattern files for further products (Squid, IIS, Snort, Zscaler, Blue Coat,
  AWS load balancers and others) ship with the package. They are written
  like your own: see "Other products".
- CEF and LEEF records inside a syslog message are kept as they are, with
  the vendor's own header, and corrected where they break the format.
- Addresses, ports, protocol, action, interfaces, NAT addresses and access
  list taken from the text of Cisco ASA, FTD and IOS traffic messages
  (see "Cisco message fields"), and addresses, users, commands and verdicts
  from sshd, sudo, su, PAM and iptables/nftables/ufw messages (see "Linux
  message fields").
- Custom mappings supplied as JSON files or Python dictionaries, and custom
  parsers supplied as pattern files, by regex or by naming the JSON keys,
  CSV columns or key=value pairs to use.
- Validation of CEF extension values against the ArcSight extension
  dictionary (`--validate`, `--strict`).
- Network receiver (`--listen udp:514`) and forwarding to UDP, TCP, or
  Kafka (`--send`), with optional rate limiting.
- Escaping of untrusted log content in both CEF header and extension
  fields, so crafted messages cannot forge header fields or split records.
- Streaming CLI with stdin/file input, tail (follow) mode across multiple
  files, optional multiprocessing, and no runtime dependencies.
- Malformed lines never abort a stream. With format auto-detection (the
  default), unparseable input falls back to a raw-message event. With a
  forced `--mode`, a line the parser rejects is still converted as a
  raw-message event and a warning is logged to stderr for the first such
  line (later ones at DEBUG).

## Installation

From PyPI:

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

From source:

```bash
git clone https://github.com/allamiro/syslog2cef.git
cd syslog2cef
pip install .
```

The GitHub releases page also provides, for every version:

- An RPM package (Fedora/RHEL) with a systemd service — see "Running as a
  Service" below.
- A Debian package (`syslog2cef_X.Y.Z-1_all.deb`) with the same systemd
  service: `sudo apt install ./syslog2cef_X.Y.Z-1_all.deb`.
- An Alpine APK with an OpenRC service:
  `apk add --allow-untrusted syslog2cef-X.Y.Z-r0.apk` (or install the
  signing key from [packaging/apk/syslogcef.rsa.pub](packaging/apk/syslogcef.rsa.pub)
  into `/etc/apk/keys/` first to verify).
- A standalone executable (`syslog2cef-X.Y.Z.pyz`) that runs on any system
  with Python 3.9+: `chmod +x syslog2cef-X.Y.Z.pyz && ./syslog2cef-X.Y.Z.pyz`.
- A source zip and sdist/wheel files.

A multi-arch (amd64/arm64) container image is published to GitHub
Container Registry on each release:

```bash
docker run -i ghcr.io/allamiro/syslog2cef < /var/log/syslog
```

Releases before 0.4.1 published the image as `ghcr.io/allamiro/syslogcef`;
that name is retired, so pull `ghcr.io/allamiro/syslog2cef` instead.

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

Every release asset is listed in a signed `SHA256SUMS` file. The RPMs
carry an embedded `rpmsign` signature (verify with `rpm --checksig`)
rather than a detached one; every other asset ships with a detached GPG
signature (`.asc`). The public key is committed at
[packaging/rpm/RPM-GPG-KEY-syslogcef](packaging/rpm/RPM-GPG-KEY-syslogcef).

## Command Line Usage

<p align="center">
  <img src="https://raw.githubusercontent.com/allamiro/syslog2cef/main/docs/demo.svg" alt="Animated demo of syslog2cef converting different formats" width="820">
</p>

```bash
# Read from stdin, write CEF to stdout
syslogcef < /var/log/syslog

# Convert one or more files and write to an output file
syslogcef /var/log/messages /var/log/secure --output events.cef

# Follow files in real time (all files are tailed concurrently)
syslogcef /var/log/asa.log /var/log/messages --tail

# Force a parser and mapping instead of auto-detection
syslogcef asa.log --mode rfc3164 --mapping syslogcef/mappings/cisco_asa.json

# Use multiprocessing for high-volume batch conversion
syslogcef big.log --multiprocess --pool-size 4
```

Options:

| Option | Description |
| ------ | ----------- |
| `paths` | Input files; stdin is used when omitted. |
| `-o, --output FILE` | Write CEF lines to a file instead of stdout. Accepts strftime codes for timed files (see "Timed output files"). |
| `-a, --append` | Append to `--output` instead of truncating it (implied for templated paths). |
| `--mode MODE` | Parser override: `rfc3164`, `rfc5424`, `rsyslog_json`, `rsyslog_file`, `journald_json`, `journald_short`, `journald_iso`, `cisco_seq`, `iso_syslog`, `kv`, `meraki`, `netscaler`, `record` (CEF, LEEF or PAN-OS CSV without a syslog header), or a name from `--patterns`. Auto-detected when omitted. |
| `--mapping FILE` | Mapping JSON file. Auto-selected from message content when omitted. |
| `--patterns FILE` | Custom parser patterns (see "Custom Parsers"); may be repeated. |
| `--check-patterns` | Run the `examples` in every `--patterns` file, print `PASS`/`FAIL` per example (and a `FAIL` line per unknown key), and exit 1 if any fail. Takes no input. |
| `--tail` | Follow input files like `tail -f`. |
| `--listen PROTO:PORT` | Receive syslog over the network instead of files/stdin: `udp:514`, `tcp:5514`, or `udp:10.0.0.5:514`. |
| `--allow-from ADDRESS` | Read `--listen` messages only from this IPv4 address or network, such as `10.0.0.0/8`. May be repeated or hold several separated by commas. Without it, every sender that can reach the port is accepted, and a warning says so. |
| `--send URL` | Forward CEF to `udp://HOST:PORT`, `tcp://HOST:PORT`, or `kafka://BROKER:PORT/TOPIC` (needs the `kafka` extra). |
| `--syslog-header` | Put a syslog header with the time and host of the event in front of each record sent with `--send` to `udp://` or `tcp://`, for collectors that need one. |
| `--eps N` | Rate-limit `--send` to at most N events per second. |
| `--multiprocess` | Convert lines using a process pool. |
| `--pool-size N` | Worker count for `--multiprocess` (default: CPU count minus one). |
| `--validate` | Check CEF extensions against the ArcSight dictionary; violations are logged as warnings. |
| `--strict` | Like `--validate`, but exit with an error on type or length violations. For checking files and mappings: with `--listen` or `--tail`, one long message would end the run. |
| `--explain` | Print, per input line, the parser, matched patterns, mapping, all fields, and the CEF record instead of bare CEF. Not with `--output`, `--send`, or `--multiprocess`. |
| `--stats` | After input ends, print line counts by parser and by msg pattern, plus the first unmatched lines, to stderr. Not with `--multiprocess`. |
| `--mcp` | Serve the Model Context Protocol on stdin/stdout (see "MCP Server"). Combines with `--patterns` and `--log-level` only. |
| `--log-level LEVEL` | Python logging level (default `WARNING`). |
| `--version` | Print the version, copyright, license and author, then exit. |

`python -m syslogcef` is equivalent to the `syslogcef` entry point.

## Python API

High-level, one call per line:

```python
from syslogcef import convert_line

line = "<166>Jan  1 12:34:56 fw01 %ASA-6-302013: Built inbound TCP connection src=10.0.0.1 dst=10.0.0.2"
print(convert_line(line))
```

Lower-level pipeline when granular control is required:

```python
from syslogcef import parse_syslog, normalize_event, to_cef

parsed = parse_syslog(line)          # ParsedEvent: pri, timestamp, host, app, msg, ...
normalized = normalize_event(parsed) # adds key/value pairs, event codes, derived fields
cef = to_cef(normalized, mapping="my_mapping.json")
```

Bundled mappings are importable from `syslogcef.mappings` (`CHECKPOINT`,
`CISCO_ASA`, `CISCO_IOS`, `CISCO_ISE`, `F5`, `FORTINET`, `GENERIC`,
`JUNIPER_SRX`, `LINUX`, `MERAKI`, `MIKROTIK`, `NETSCALER`, `PALO_ALTO`,
`PFSENSE`, `SONICWALL`, `SOPHOS`, `SYMANTEC_EP`, `VMWARE`, `WATCHGUARD`,
`WINDOWS`, or `load_mapping(name)`).

## Mapping Files

A mapping is a JSON object that controls the CEF header and extension
fields. Values are Python %-format templates resolved against the
normalized event's fields:

```json
{
  "deviceVendor": "Cisco",
  "deviceProduct": "ASA",
  "deviceVersion": "auto",
  "eventClassId": "asa.%(event_code)s",
  "name": "%(message_short)s",
  "severity_map": { "6": "2", "3": "6" },
  "extensions": {
    "src": "%(src)s",
    "dst": "%(dst)s",
    "cs1Label": "rawEvent",
    "cs1": "%(raw)s"
  }
}
```

- Header keys: `deviceVendor`, `deviceProduct`, `deviceVersion`,
  `eventClassId`, `name`.
- `severity_map` translates syslog severity (0-7) to CEF severity (0-10);
  unmapped values pass through.
- `extensions` maps CEF extension keys to templates. Extensions that
  resolve to an empty value are omitted, and so is a custom-field label
  (`cs1Label`, `cn1Label`, ...) whose paired value is omitted.
- Available template fields include `host`, `app`, `pid`, `msgid`, `msg`,
  `message_short` (first 120 characters), `raw`, `raw_kv`, `event_code`,
  `facility`, `severity`, `ts`, plus every key=value pair extracted from
  the message, any RFC5424 structured-data or journald fields, and the
  named groups captured by pattern files (see "Custom Parsers").
- `device_host` and `device_host_long` carry the same value as `host`,
  split by the `dvchost` length limit (100 characters): `device_host` is
  the host when it fits in `dvchost` and empty otherwise, and
  `device_host_long` is the host only when it is longer. Use them as
  `"dvchost": "%(device_host)s"` plus `"shost": "%(device_host_long)s"`
  to report the sending device as `dvchost` while a valid long FQDN
  stays in `shost` (no truncation, no `--strict` failure).
- `device_ip` is the host when it is an IPv4 address and empty otherwise,
  for `dvc`. `proto_name` is the protocol by name (`TCP`) also when the
  device logs its number (`6`).
- `"split_addresses": true` moves an IPv6 address found in `src`, `dst`,
  `sourceTranslatedAddress` or `destinationTranslatedAddress` to `c6a2`,
  `c6a3`, `c6a4` or `c6a1`, with a label, because the CEF dictionary types
  the former as IPv4. It also drops a translated port that has no
  translated address. Any other invalid value is left for `--validate`
  and `--strict` to report.
- Every mapping inherits the default extensions `msg`, `shost` (the
  syslog host), `rt` and `cs1Label`/`cs1` (the raw line). Override one to
  change it, or set it to `""` to omit it.
- In the bundled Cisco ASA, Cisco IOS, F5 BIG-IP, Palo Alto, Juniper SRX,
  pfSense and Check Point mappings the syslog
  host is the reporting appliance, so they emit it as `dvchost` (via the
  pair above) instead of `shost`. A host longer than 100 characters is
  emitted as `shost` instead. FortiGate and Sophos set `dvchost` from the
  record's own device name and keep the inherited `shost`; the Linux and
  VMware mappings report the syslog host as `shost`.

Field templates that reference missing keys resolve to an empty string
rather than failing the event. Mapping files and Python mapping dictionaries
are validated before rendering; malformed templates, severity maps, and CEF
extension keys fail with a configuration error instead of corrupting a record.
See [docs/cef_fields.md](docs/cef_fields.md) for every CEF key, and for what to
know when sending to ArcSight or to another SIEM.

## MCP Server

`syslogcef --mcp` is a [Model Context Protocol](https://modelcontextprotocol.io)
server for working out how a device's logs convert, from an editor or
assistant that speaks MCP. Register it as a stdio server:

```json
{
  "mcpServers": {
    "syslog2cef": { "command": "syslogcef", "args": ["--mcp"] }
  }
}
```

| Tool | Purpose |
| ---- | ------- |
| `convert_syslog` | Convert up to 1000 lines and list values that violate the ArcSight dictionary. With `explain`, also show the parser, the mapping and every field. Takes a mapping, a mode, or a pattern file to try out. |
| `check_patterns` | Validate a pattern file and run its examples. |
| `get_mapping` | Show a bundled mapping, as a starting point for your own. |
| `find_cef_field` | Find CEF keys by name or by source field name, with type and maximum length. |

The tools work on the text they are given. They open no file named by the
client and no network connection, and a pattern or mapping passed to a call
applies to that call only. Add `--patterns FILE` to make your own patterns
available in every call. Log lines sent through a client reach whatever
model it uses, so remove sensitive data from samples first.

## Cisco message fields

ASA, FTD and IOS state who talked to whom in prose, not key=value pairs.
For the common traffic messages syslogcef extracts it:

```text
%ASA-4-106023: Deny tcp src outside:198.51.100.7/5555 dst inside:10.2.2.2/443 by access-group "out_in"

act=denied proto=TCP src=198.51.100.7 spt=5555 dst=10.2.2.2 dpt=443
deviceInboundInterface=outside deviceOutboundInterface=inside
cs2Label=accessList cs2=out_in
```

| Device | Messages |
| ------ | -------- |
| ASA, FTD | Connections (`302013`-`302016`, `302020`, `302021`), denied traffic (`106001`, `106006`, `106007`, `106014`, `106015`, `106021`, `106023`), access list log (`106100`), translations (`305011`), traffic to the device (`710002`, `710003`, `710005`), logins (`605004`, `605005`), logouts (`611103`), WebVPN sessions (`721016`, `721018`) |
| FTD | Security events (`430001`-`430005`) |
| IOS, IOS XE | Access list log (`SEC-6-IPACCESSLOG*`, `IPV6_ACL-6-ACCESSLOG*`), logins (`SEC_LOGIN`) |

- `duser` is the user that the identity firewall or FTD (`User`) names for the
  source of a connection. A name behind the user agent, URL or host of a request
  is not read, because the client writes those.
- `src` is the side that opened the connection. ASA lists the
  lower-security side first even for an outbound connection, so the two
  are swapped for `Built outbound`. A `Teardown` message does not say who
  opened the connection; its endpoints are reported in the order listed.
  Join it to the `Built` message on `externalId`, the connection number.
- IPv6 addresses go to `c6a2` (source) and `c6a3` (destination).
- NAT addresses appear in `sourceTranslatedAddress` and
  `destinationTranslatedAddress` only when they differ from the real ones.
- `key=value` pairs in the message and fields captured by a pattern file
  win over the extracted ones.

## Firewall message fields

These devices are recognized by the structure of the message, whatever
syslog header they use:

| Device | Format | Event class ID |
| ------ | ------ | -------------- |
| Palo Alto PAN-OS | Default CSV. Fields from traffic, threat, decryption, tunnel, GlobalProtect, authentication, User-ID, HIP match, correlation and configuration logs; other types are identified only | `panos.TRAFFIC.end` |
| Juniper SRX | Structured syslog (`set security log format sd-syslog`) from `RT_FLOW`, `RT_IDP`, `RT_UTM` and other `RT_` programs | `srx.RT_FLOW_SESSION_CREATE` |
| pfSense, OPNsense | `filterlog` | `filterlog.block` |
| Check Point | Log Exporter, `syslog` and `splunk` format | `checkpoint.Drop` |
| SonicWall | Default syslog (`id=firewall sn=...`) | `sonicwall.98` |
| WatchGuard Firebox | Messages with a `msg_id` | `watchguard.3000-0148` |
| Cisco Meraki | MX, MR and MS events | `meraki.flows` |
| MikroTik RouterOS | Firewall and login messages | `routeros.firewall` |
| Citrix NetScaler (ADC) | Audit log | `netscaler.TCP.CONN_TERMINATE` |
| Cisco ISE | `CISE_` categories | `ise.5200` |
| Symantec Endpoint Protection | Manager syslog | `sep.traffic` |
| Windows | Security and other event logs as JSON (Winlogbeat, NXLog) or XML | `windows.4625` |

- All report the addresses, ports, protocol and `act`; where the device
  logs them, also the user, application, interfaces, byte counts, session
  (`externalId`), URL (`request`) or file (`fname`), and category (`cat`).
- `cs2` is the rule, `cs3` and `cs4` the source and destination zones,
  `cs5` the threat or attack name.
- `act` is the device's own word when it logs one (`allow`, `Drop`), and
  `permitted` or `denied` when only the kind of message says so.
- NAT addresses appear only when they differ from the real ones. IPv6
  addresses go to `c6a2` and `c6a3`.
- pfSense and OPNsense write the same `filterlog` format, so both are
  reported as `pfSense`. `cs2` holds the tracking ID on pfSense and the
  rule label on OPNsense.
- `msg` is cut to its 1023-character limit. The whole line is in `cs1`.

## Linux message fields

The Linux mapping reports what common security messages state in prose:

```text
sshd[24200]: Failed password for invalid user admin from 203.0.113.7 port 52144 ssh2

act=denied src=203.0.113.7 spt=52144 duser=admin
```

| Program | Messages | Fields |
| ------- | -------- | ------ |
| sshd | Logins, invalid users, disconnects, failed negotiation | `src`, `spt`, `duser`, `act` |
| sudo | Commands run and refused | `suser`, `duser`, `act`, the command in `cs2` |
| su, PAM | Switched users, failed authentication, sessions, accounts that are denied, locked or expired | `suser`, `duser`, `act`, `src` |
| useradd, usermod, userdel, gpasswd, passwd, chsh, chfn, chage | The account changed, and who changed it when stated | `suser`, `duser` |
| Kernel | iptables, nftables and ufw log lines | `src`, `spt`, `dst`, `dpt`, `proto`, the interfaces, `act` |
| Any other | `key=value` pairs with these meanings, when valid | `src`, `spt`, `dst`, `dpt`, `proto`, `act`, `suser`, `duser` |

- `duser` is the account being logged in to or switched to; `suser` is the
  user who asked for it.
- `act` is `permitted` or `denied`, and absent when the message does not
  say. For a firewall line it comes from the log prefix you configured, such
  as `[UFW BLOCK]` or `DROP: `.
- IPv6 addresses go to `c6a2` (source) and `c6a3` (destination).
- Login names are chosen by whoever connects. A name written to look like an
  address or a `key=value` pair stays in `duser`.
- A field captured by a pattern file wins over the built-in reading. In your
  own mapping, use the names above, or `%(linux.src)s` and so on for exactly
  the values this table describes.

## Timestamps without a year

RFC3164, journald short, Cisco console lines and many device formats
stamp `Jan  1 12:34:56` with no year. syslogcef dates such a timestamp to
its most recent occurrence that is not more than one day ahead of the
current time: log lines describe events that already happened. A `Jan 1`
line converted in November is dated January of the current year, while a
line stamped just after midnight on New Year's Eve (a sender clock or
timezone slightly ahead) lands in the new year. Pass `now=` to
`parse_syslog`/`convert_line` to date archived files relative to when
they were written.

## Field Dictionary

`syslogcef/dictionary.json` is the single source of truth for CEF field
knowledge, derived from the ArcSight Extension Dictionary (see
[docs/cef_fields.md](docs/cef_fields.md)):

- **Key metadata** — data type, maximum length, and producer/consumer
  scope for every CEF key. `--validate`/`--strict` check types and
  lengths from it, and warn (without failing) when producer output sets
  a consumer-side key such as `rawEvent`.
- **Field aliases** — common source-log names mapped to canonical CEF
  keys: `srcip`/`source_ip` → `src`, `dstport` → `dpt`, `user` →
  `suser`, `rcvdbyte` → `in`, `action` → `act`, and ~50 more. Aliases
  are applied during normalization for **every** event — including
  key=value pairs extracted from adaptively-parsed unknown formats — so
  mappings and validation always see canonical names. Original keys are
  preserved and an explicit canonical key is never overwritten. Source key
  casing is normalized as well (`SRCIP`, `SrcIp`, and `srcip` all make `src`
  available), while parsed syslog envelope fields such as host and severity
  remain authoritative over same-named text in the message.

This means a Fortinet-style `srcip=10.1.1.1 dstport=443` and an unknown
device emitting the same pairs behind an unrecognized prefix both end up
with `src` and `dpt` available to mapping templates, with no per-device
configuration.

## Other products

Products that need no code of their own are described by pattern files in
[syslogcef/patterns/](syslogcef/patterns/), one per product: Apache HTTP
Server error logs, Arista (Untangle) NG Firewall, Atlassian audit events
(organization, Jira and Confluence Cloud, Data Center), authentik, AWS
(CloudTrail, WAF, Network Firewall, load balancers, CloudFront, Route 53 with
its Resolver, VPC and transit gateway flow logs, GuardDuty, Security Hub),
Azure Firewall, network security groups and virtual networks, Barracuda WAF,
Blue Coat ProxySG, Box, Cisco Duo, Firepower Management Center (audit), Secure
Email Gateway (web interface), Secure Endpoint, Stealthwatch and Umbrella,
Claroty, Cloudflare Logpush (firewall, HTTP requests, Spectrum, Gateway,
Access, audit, network analytics and device monitoring), CoreDNS, Cortex XDR,
CrowdStrike Falcon, Cursor (audit), CyberArk Vault and Identity Security
Platform, ESET PROTECT, Exchange HttpProxy, F5 BIG-IP ASM and Telemetry
Streaming, Falco, GitHub, GitLab, Google Cloud (audit, DNS, firewall and flow
logs) and Workspace, HashiCorp Vault, HPE Aruba CX, Infoblox (audit), Istio
and Envoy, Ivanti (Pulse) Connect Secure, Jamf Pro, Protect and Compliance
Reporter, Juniper firewall filters and NetScreen, Keycloak, Kubernetes audit
events (also from Azure), LastPass, Mattermost, Menlo Security, Microsoft
Defender XDR, DHCP, Entra ID, IIS and SQL Server (logins), Mimecast,
ModSecurity, MongoDB, Mosquitto, MySQL (Enterprise Audit, error log and
refused logins, also of MariaDB), Netskope, Nozomi Networks, Okta, OpenCanary,
osquery, pfSense web logins, PingDirectory, PingFederate, PingOne, Pleasant
Password Server, PostgreSQL, Proofpoint on Demand, QNAP, SentinelOne, Slack,
Snort and Suricata, Snowflake, Sophos Web Appliance, Squid, Stormshield,
Sublime Security, Symantec Endpoint Security (cloud), Tanium, Teleport,
Trellix ePO and Network Security, Trend Vision One, Unbound, Vectra, Veeam,
VMware Carbon Black Cloud, vCenter (all events) and ESXi (shared secret), Wiz
Defend, Zeek and Zscaler (also Private Access). They are used when the message
fits and no other rule knows the device.

Any other JSON message reports the addresses, ports, user, request and
status that it states under a usual name, such as `client_ip`, `srcIp` or
`{"source": {"ip": ...}}`. The names are listed in
[syslogcef/fields/json.json](syslogcef/fields/json.json). Request headers,
parameters and similar parts, which a client fills as it likes, are not
read.

Is your device missing? Write a pattern file for it (next section), and
consider contributing it:
[CONTRIBUTING.md](CONTRIBUTING.md#adding-a-device-or-log-format) shows where
it goes.

## Custom Parsers

When a device's messages carry values syslogcef does not pick out, or its
header format is not recognized at all, a pattern file teaches it the format
without any code. Named regex groups become fields, and a mapping turns
them into CEF extensions:

```json
{
  "patterns": [
    {
      "name": "sshd_auth",
      "match": "msg",
      "app": ["sshd", "sshd-session"],
      "regex": "^(?P<outcome>Accepted|Failed) %{NOTSPACE:auth_method} for (?:invalid user )?%{USER:suser} from %{IP:src} port %{PORT:spt}",
      "mapping": "sshd-mapping.json",
      "examples": [
        {
          "line": "<38>Nov 21 10:15:09 bastion sshd[2214]: Accepted publickey for deploy from 198.51.100.4 port 40022 ssh2",
          "expect": {"outcome": "Accepted", "suser": "deploy", "src": "198.51.100.4", "spt": 40022}
        }
      ]
    }
  ]
}
```

```bash
syslogcef --stats /var/log/secure > /dev/null          # which lines need work
syslogcef --explain --patterns sshd.json < sample.log  # what each line becomes
syslogcef --patterns sshd.json --check-patterns        # run the examples
syslogcef --patterns sshd.json /var/log/secure         # convert
```

- `"match": "msg"` patterns read fields out of the message after the
  header is parsed; `"match": "line"` (the default) patterns parse a whole
  line whose header no built-in parser knows, filling `pri`, `host`, `app`,
  `pid`, `msgid`, `msg`, and `ts` (with `timestamp_format`).
- Shorthands such as `%{IP:src}`, `%{PORT:spt}` and `%{USER:suser}` stand
  in for tested regexes. Named groups other than those header fields
  become fields that mapping templates can use (`%(src)s`).
- JSON, CSV and key=value messages need no regex: `"format": "json"` with
  `"fields": {"src": "client.ip"}` reads them by name, `values` translates
  what the device writes, and `vendor` and `product` name it without a
  mapping file. See
  [JSON, CSV and key=value messages](docs/patterns.md#json-csv-and-keyvalue-messages).
- `mapping` (a bundled mapping name or a JSON file next to the pattern
  file) applies to the events the pattern matches; `--mapping` still wins.
- Files are validated at startup, so a bad regex or mapping fails with a
  clear message instead of mid-stream. An unknown key (often a typo such
  as `"exmaples"`) is ignored with a warning, and `--check-patterns`
  reports it as a failure. Use `description` for notes. Pattern names also
  work as `--mode` values.
- In the service, set `EXTRA_ARGS=--patterns /etc/syslogcef/patterns/sshd.json`.
- Your regexes run against untrusted log content: anchor them and avoid
  nested quantifiers (ReDoS).

[docs/patterns.md](docs/patterns.md) is the full guide: a step-by-step
OpenSSH walkthrough, every pattern key, the shorthand table, examples,
error messages, and troubleshooting. Ready-to-use files are in
[examples/patterns/](examples/patterns/).

From Python, load the same files or register full parser functions:

```python
from syslogcef import register_parser, load_patterns

load_patterns("patterns.json")               # same file format
register_parser("marker", my_parse_fn)       # fn(line) -> ParsedEvent | None
```

## Running as a Service

The RPM and Debian packages install a systemd unit and an environment
file (the Alpine APK installs the equivalent OpenRC service with its
configuration in `/etc/conf.d/syslogcef`):

- `/etc/syslogcef/syslogcef.conf` — input file, output file, and extra
  arguments for the converter.
- `syslogcef.service` — runs `syslogcef --tail` against the configured
  input and appends CEF to the configured output.
- `syslogcef@.service` — template unit for running several independent
  pipelines from `/etc/syslogcef/conf.d/` (see below).
- `/etc/logrotate.d/syslogcef` — daily rotation for flat `.cef` archives.

```bash
sudo dnf install syslog2cef-*.rpm
sudo vi /etc/syslogcef/syslogcef.conf
sudo systemctl enable --now syslogcef
```

The environment file has three variables; everything else goes through
`EXTRA_ARGS`, which accepts any command line flag (`--mode`, `--mapping`,
`--listen`, `--allow-from`, `--send`, `--syslog-header`, `--eps`, `--validate`, `--strict`,
`--multiprocess`, `--log-level`, ...):

```bash
# File(s) to follow for new syslog lines, separated by spaces.
INPUT_FILE=/var/log/messages

# File that converted CEF events are appended to.
OUTPUT_FILE=/var/log/syslogcef/events.cef

# Extra arguments; leave INPUT_FILE empty and use --listen for a
# network daemon: EXTRA_ARGS=--listen udp:514 --allow-from 10.0.0.0/8 --send tcp://siem:514
EXTRA_ARGS=
```

### Timed output files

`OUTPUT_FILE` (and `--output` generally) accepts strftime codes; the
file is reopened whenever the rendered path changes and parent
directories are created automatically:

```bash
# New file each hour, grouped in a directory per day:
OUTPUT_FILE=/var/log/syslogcef/%Y-%m-%d/events-%H.cef
```

Unsupported `%` codes are rejected at startup (use `%%` for a literal
percent). Keep templated outputs in a dated subdirectory as shown above:
the installed logrotate snippet rotates every flat `.cef` file directly
under `/var/log/syslogcef/`, and a templated file rendering flat there
would be rotated twice. Prefer a stable filename if a downstream
collector reads the archive — flat files are rotated daily by logrotate
instead.

### Multiple pipelines (one input per output)

To map specific inputs to specific outputs, run one instance of the
template unit per pipeline. Each instance reads its own file in
`/etc/syslogcef/conf.d/` (a commented `example.conf.sample` is
installed there) and has independent restart, logs, and options:

```bash
sudo cp /etc/syslogcef/conf.d/example.conf.sample /etc/syslogcef/conf.d/secure.conf
sudo cp /etc/syslogcef/conf.d/example.conf.sample /etc/syslogcef/conf.d/firewall.conf
sudo vi /etc/syslogcef/conf.d/secure.conf     # /var/log/secure  -> secure.cef
sudo vi /etc/syslogcef/conf.d/firewall.conf   # --listen udp:514
sudo systemctl enable --now syslogcef@secure syslogcef@firewall
```

On Alpine, OpenRC gets the same result with symlinked services:

```bash
sudo ln -s syslogcef /etc/init.d/syslogcef.firewall
sudo cp /etc/conf.d/syslogcef /etc/conf.d/syslogcef.firewall
sudo vi /etc/conf.d/syslogcef.firewall   # set a distinct INPUT_FILE and OUTPUT_FILE
sudo rc-update add syslogcef.firewall && sudo rc-service syslogcef.firewall start
```

Give every instance its own `INPUT_FILE` and `OUTPUT_FILE` — two
instances sharing them would process the same events twice and append
to the same file concurrently.

[docs/capacity.md](docs/capacity.md) says how many lines per second to expect,
what happens when more arrive or a destination is down, and which limits
apply.

See [packaging/rpm/](packaging/rpm/) for the spec file and build
instructions, including GPG signing of the RPM.

## Security

Log content is treated as untrusted input. Header and extension values are
escaped per the CEF specification before rendering, and CR/LF in header
fields are replaced with spaces so records cannot be split or spoofed. To
report a vulnerability, see [SECURITY.md](SECURITY.md) — please do not open
public issues for security reports.

## Development

```bash
git clone https://github.com/allamiro/syslog2cef.git
cd syslog2cef
python -m venv .venv
source .venv/bin/activate
pip install -e .[test]
pytest
```

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Notable
changes are tracked in [CHANGELOG.md](CHANGELOG.md).

## Citation

If you use syslog2cef in research or published work, please cite it. The
metadata is in [CITATION.cff](CITATION.cff), and GitHub's "Cite this
repository" button produces APA and BibTeX from it.

```bibtex
@software{suliman_syslog2cef,
  author  = {Suliman, Tamir},
  title   = {syslog2cef: Convert syslog to ArcSight Common Event Format (CEF)},
  version = {0.11.0},
  year    = {2026},
  url     = {https://github.com/allamiro/syslog2cef},
  license = {MIT}
}
```

## License

MIT — see [LICENSE](LICENSE). Copyright (c) Tamir Suliman.
