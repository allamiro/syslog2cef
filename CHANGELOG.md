# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.13.0] - 2026-12-28

### Added

- Encrypted connections: `--listen tls:PORT` receives syslog over TLS and
  `--send tls://HOST:PORT` forwards over TLS, each on any port. Certificates,
  keys and the authorities to trust are files you name (`--listen-cert`,
  `--listen-key`, `--listen-ca`, `--send-ca`, `--send-cert`, `--send-key`).
  A destination is verified in full by default; `--send-verify ca` leaves out
  the host name and `--send-verify none` everything. The host name must be among
  the alternative names of the certificate.
- The TCP receiver reads messages that state their length instead of ending with
  a newline (RFC 5425, RFC 6587), as rsyslog and syslog-ng can send them. Such a
  message stays one event when it holds line breaks, which become `\n` in the
  record. A stated length above 1 MiB closes the connection.

### Changed

- The README shows each way to run the program as a terminal picture with the
  command and what it prints: a pipe, whole files, files that grow, the network,
  a container and `--explain`. The picture at the top types its command first.
  The pictures of files that grow move: `tail -f` shows a line as a device
  writes it, and its record appears on the terminal, or arrives over TCP, over
  TLS or at a Kafka topic.
  The pictures are drawn from the real output by `docs/pictures.py`, and a test
  fails when they no longer match it.
- The TCP receiver splits what it receives into messages about three times as
  fast. Conversion, which takes most of the time, is unchanged.

### Fixed

- The name and `msg` of a record no longer start with spaces. `sudo` writes
  spaces before the user name, and rsyslog puts a second space before the text
  when it forwards in RFC 5424 format; both ended up in the record. `cs1` still
  holds the line as it came.
- Ctrl-C always ends a run with status 130. With `--multiprocess` it could, very
  rarely, print a traceback and end with status 1.
- The COPR and Debian packages of 0.12.0 build on machines without `git`. A test
  of the packaging scripts needed it, which stopped the build. The converter
  is not affected.
- The service starts as a network receiver. With `INPUT_FILE=` left empty and
  `--listen` in `EXTRA_ARGS`, as `syslogcef.conf` describes it, every start since
  0.3.0 ended with `--tail requires input file paths`. `--tail` together with
  `--listen` is accepted now and changes nothing.
- `--listen` on a port that is in use ends the run before the file of `--output`
  is emptied.

## [0.12.0] - 2026-12-26

### Security

- `--allow-from ADDRESS` limits which addresses and networks may send to
  `--listen`. A receiver started without an address, such as `udp:514`, still
  accepts every sender that can reach it, and now logs a warning that says so.

### Added

- A source package for the official Debian archive, in
  `packaging/debian/official/`. Each release builds and tests it on Debian sid
  and uploads it to mentors.debian.net for review by Debian. The `.deb` of the
  GitHub releases does not change.
- One RPM for every RPM distribution, `syslog2cef-X.Y.Z-1.any.noarch.rpm`, in
  each release. It holds the standalone program and works with any Python from
  3.9, so it also installs on RHEL 8 and its rebuilds, Amazon Linux 2023 and
  openSUSE. The `fcNN` file works on that Fedora release only.
- Every release page starts with the install command of each package, and the
  container, PyPI, Debian and the release page are linked under "Deployments".
- `brew install allamiro/tap/syslog2cef` installs the converter on macOS and
  Linux from a [Homebrew tap](https://github.com/allamiro/homebrew-tap) that
  follows the releases.

### Changed

- A pull request that changes only documentation runs the tests that read it and
  skips the package and container builds.
- The README is short: installation, a first conversion, the recognized products
  and links. Its reference parts are guides now: `docs/install.md`,
  `docs/usage.md`, `docs/devices.md` and `docs/mappings.md`.
- The animated picture shows three devices with the real output of the
  converter. It stands still for people who switched motion off, and phones get
  a narrow version.

### Fixed

- The RPM packages of the COPR repository contain released code only. A change to
  the packaging files between two releases rebuilt the package from `main`, with
  unreleased changes under the version number of the last release. This happened
  with 0.8.1 and 0.9.0.

## [0.11.0] - 2026-12-26

### Upgrade notes

- Events of the products listed under Added had the header `Linux|Syslog` and
  the event class ID `linux.syslog`. They now have the vendor, the product and
  the event ID of the device, and the name of the syslog host moves from `shost`
  to `dvchost`. Adapt SIEM rules that select on these.

### Added

- Logins to databases: refused logins of MySQL and MariaDB, failed and
  successful logins of Microsoft SQL Server and MongoDB. The address, the user
  and the verdict are reported. They were left in the message only.
- Every event of VMware vCenter has its own event class ID, such as
  `VmPoweredOnEvent`, and the user. Only logins and file transfers had.
- Pattern files for the audit logs of Jira and Confluence Cloud, Cisco Firepower
  Management Center and Cursor, for Jamf Protect and Compliance Reporter, Juniper
  NetScreen, MongoDB, the error log of MySQL 8 and Tanium, and for Cloudflare
  audit logs from the API.

### Fixed

- A JSON record with a comma after it, as in a list with one record per line,
  was not read as JSON. MySQL Enterprise Audit writes its log like this.
- The later parts of a long Cisco ISE message were not recognized when two
  spaces came before the first field, or when a part started within a value.

## [0.10.0] - 2026-12-26

### Security

- Ivanti (Pulse) Connect Secure: a login name written like the start of a message,
  `alice(X)[] - ...`, was reported as the user `alice`. No user is reported now.
  Since 0.8.0.

### Upgrade notes

- Events of the products listed under Added had the header `Linux|Syslog` and
  the event class ID `linux.syslog`. They now have the vendor, the product and
  the event ID of the device. The name of the syslog host moves from `shost` to
  `dvchost` in them. Adapt SIEM rules that select on these.
- In JSON events that name both, `suser` is who acted and `duser` the account
  acted on: AWS CloudTrail, GitHub, Teleport and Microsoft Defender. Otherwise
  `duser` still holds the user, as before.
- An event of a product read by a pattern file that states no event ID of its
  own has the name of the pattern as its event class ID. Some Apache, Vectra,
  Trellix, Cortex XDR and Kubernetes events had `syslog`.

### Added

- Pattern files for Arista (Untangle) NG Firewall, Atlassian Data Center,
  authentik, AWS CloudTrail, WAF, Network Firewall and Route 53 Resolver, Box,
  Cisco Duo and Secure Endpoint, Cloudflare firewall, HTTP, Spectrum, Gateway,
  Access and audit logs, CyberArk Identity Security Platform, ESET PROTECT, F5
  BIG-IP Telemetry Streaming, GitHub, GitLab, Google Cloud and Workspace,
  HashiCorp Vault, Infoblox audit logs, Ivanti (Pulse) Connect Secure, LastPass,
  Mattermost, Microsoft Defender XDR and Entra ID, Mimecast, ModSecurity, MySQL
  Enterprise Audit, Netskope, Okta, OpenCanary, osquery, PingOne, Pleasant
  Password Server, PostgreSQL, SentinelOne, Slack, Snowflake, Stormshield,
  Suricata, Teleport, Trend Vision One, VMware Carbon Black Cloud, Zeek and
  Zscaler Private Access.
- The user in more messages: `User` of Cisco FTD, the identity firewall, logout
  and WebVPN messages of ASA, WatchGuard VPN, quota and login messages, HPE Aruba
  CX logins, denied, locked and expired accounts of PAM, and the tools that change
  accounts on Linux.
- A pattern may give `src` or `dst` a value with a port, `192.0.2.7:443`. The
  port is reported in `spt` or `dpt`.

### Fixed

- Connections that Microsoft Defender and Carbon Black Cloud report as inbound
  had the source and the destination the wrong way round.
- A log level before the program, as in `INFO  uvm[0]:`, was reported as the host.
- PostgreSQL logs in CSV without a syslog header had part of the record as the
  name of the host.

## [0.9.3] - 2026-12-26

### Security

- A client can no longer choose the source of the event when a web application
  logs the request body as part of a JSON record. A body written like a record
  of Azure Firewall (since 0.9.0), an Azure network security group or a
  Kubernetes cluster in Azure (both since 0.9.2) was read in place of the
  record itself.
- An address, user or verdict within an object of a JSON record, such as
  `request` or `payload`, is reported only when the record states none itself. A
  parameter `SourceIp` came before `src_ip` of the record. Since 0.8.0.

### Added

- Cisco ASA and FTD: a host that the firewall writes by its name, as in
  `dmz:web-srv/443`, is reported in `shost` or `dhost`. It was left out.
- Azure virtual network flow logs with one flow in the record. They replace the
  logs of network security groups, which were read already.
- VMware ESXi: access with the shared secret in messages with an RFC 5424
  header. Claroty CTD: assets without an address of their own whose name is one.

### Changed

- An IPv4 address written as IPv6 (`::ffff:192.0.2.1`, or
  `0:0:0:0:0:FFFF:C000:0201` as Trellix ePO writes it) is reported as IPv4 in
  `src` and `dst`, from every device. HAProxy and Trellix ePO events had it in
  `c6a2` and `c6a3`.
- In a JSON record that has both `src` and `clientIp`, such as those of Trend
  Vision One, the source is `src`, which belongs to the `dst` and the ports.

## [0.9.2] - 2026-12-25

### Upgrade notes

- The products in the first item under Added change vendor, product and event
  class ID, as in 0.9.1. SIEM rules that find them as `Linux|Syslog` must use
  the new names. For Falco and Symantec Endpoint Security (cloud) the user is
  in `suser`, not `duser`.

### Security

- One long line can no longer keep the program busy. In a line of unknown
  format, separators after the word that follows the time (`host,,,,`) were
  checked one after the other, which took ten seconds for 40,000 of them and
  far longer for the longest line that TCP accepts. Anyone who could send a
  message to a receiver could hold it up. Since 0.3.3.
- What a client sends to a web server can no longer choose the source address
  of the event. A login name like `a | 192.0.2.66 - b` was read as a column
  and a client of its own. In a line that was not recognized, because the
  client was logged as a host name or the URL was longer than 4,096
  characters, `src=`, `dst=`, `act=` and `suser=` in the name, the URL or the
  user agent were reported. No valid login is needed. Since 0.8.0.
- In a mapping of your own, `%(src)s`, `%(dst)s`, `%(spt)s`, `%(dpt)s` and
  `%(act)s` no longer hold pairs that were typed into an access log or into
  the message of a login program such as sshd or sudo. In an access log this
  goes for `%(suser)s` and `%(duser)s` too. What was read from the message, or
  by a pattern file of yours, is still there.

### Fixed

- The client is read from access log lines without a status, and from those
  with a URL of more than 4,096 characters.
- A JSON record is no longer taken for one of another product, and its source
  left out, because of names in an object that this product does not have, such
  as the query of a web request. This concerned Cortex XDR, CrowdStrike, Menlo
  Security and Nozomi Networks, for example.
- `dvcpid` of an event read by a pattern file that ships with syslogcef is the
  process ID of the header, never a `pid=` in a URL.

### Added

- More formats that are recognized now: Aruba CX switches, Azure network
  security group flow logs, Cisco Secure Email Gateway (web interface),
  Cloudflare Logpush (network analytics and device monitoring), Cortex XDR
  agent events, Exchange HttpProxy, Falco, Kubernetes audit events from Azure,
  Nozomi Networks variables, PingFederate, SentinelOne alerts, Sublime
  Security, Symantec Endpoint Security (cloud), Trellix ePO in the cloud and
  with the names of its database, version 3 of the AWS VPC flow logs, access to
  ESXi with the shared secret, and Wiz Defend. Each is a pattern file.
  FortiManager and structured messages of other Junos programs than the
  firewall are recognized too.
- The source, and more, from messages of products that were known: the client
  behind the tunnel in Netskope records, IPv6 clients of Istio, ICMP in Azure
  Firewall, Barracuda WAF users with a space in the name, PingDirectory over
  syslog, QNAP and Veeam in more wordings, later parts of a Cisco ISE message,
  Firepower events with `%NGIPS` or without a code, ASA messages without the
  colon, access points that leave or are assigned, FortiMail virus events,
  risks found by Symantec Endpoint Protection, Palo Alto records after a dash,
  dhcpd leases for IPv6, audit records of new users and groups, HAProxy lines
  without a header and access logs without a status.
- Events read by a pattern file that ships with syslogcef state the program and
  the process ID again (`sproc`, `dvcpid`). 0.9.1 left them out for the products
  that it added. With the mapping `generic`, your own patterns report `dvcpid`.
- In a pattern file with `"format": "json"`, the last name of a path may hold
  dots itself: `output_fields.fd.name`.

## [0.9.1] - 2026-12-25

### Upgrade notes

- **The products listed first under Added change vendor, product and event
  class ID.** They were reported as `Linux|Syslog|...|linux.syslog`. SIEM
  rules that find them that way must use the new names. Their events no longer
  state the program and process ID (`sproc`, `dvcpid`), and the host is in
  `dvchost`, as with other devices.

### Security

- A login name in brackets can no longer pose as a device. As the user name of
  a failed FTP login (`[NAME] FAIL LOGIN`) or in a cron line, the text of a
  Palo Alto CSV record, a WatchGuard message or a CEF record after one word was
  reported as an event of that device, with the addresses that it stated.
- A JSON message whose priority is an object or a list no longer writes a
  Python traceback to the log for each message.
- One JSON message with half of a character in it, such as
  `{"username":"bob\ud800"}`, can no longer stop the program. The record could
  not be written, whatever the output, so anyone who could send a message to a
  receiver (`--listen`) or write a line to a followed file could end it. `\ufffd`
  now stands in its place.
- One byte that is not UTF-8 no longer stops `... | syslogcef`. Standard input
  is read like a file: as UTF-8, with `\ufffd` for what is not.

### Added

- Formats that are recognized now: Apache HTTP Server error logs, Atlassian
  audit events, AWS VPC flow logs (also with more fields, and of ECS tasks),
  transit gateway flow logs, GuardDuty and Security Hub, Cisco Umbrella proxy,
  IP and intrusion logs, Claroty, F5 BIG-IP ASM, Jamf Pro, Juniper firewall
  filters, Keycloak admin events, Menlo Security, Netskope, Nozomi Networks,
  pfSense web logins, Squid's extended format and Trellix (FireEye) Network
  Security. Each is a pattern file.
- Messages that rsyslog shortened (`message repeated 2 times: [ ... ]`) are
  read like the message inside. `msg` still holds the whole text.
- Addresses, users and verdicts from more messages: Cisco ASA 304001, 313005
  and 338301, IOS messages that name the module (`%SYS-SW1-6-LOGOUT`), IOS XE
  firewall drops and Nexus logins; blocked DHCP and router advertisements of
  Meraki; ARP spoofing and domain matches of WatchGuard; SonicWall over IPv6
  or behind a relay; Symantec Endpoint Protection without its syslog tag, and
  application control; the NetScaler application firewall; IIS connection
  errors; vCenter logins and transfers; sshd's `PAM 2 more authentication
  failures`; HAProxy, dhcpd with IPv6, dnsmasq, OpenVPN and audit records of
  encryption keys.
- More names of addresses in JSON, and lists that hold one value.

### Fixed

- An input file that cannot be read no longer empties the file named with
  `--output`: inputs are checked before the output is opened.
- A missing, unreadable or unwritable file, a folder given as a file, and a
  port of `--listen` that is in use end the run with one line that says why,
  and status 1, not a Python traceback. `| head` ends it silently with status
  141.
- Standard output is always UTF-8, like output files. In another locale a
  character that it lacks ended the run.
- Palo Alto records right after the host of an RFC 5424 header are read. Their
  first columns were taken for the program and process ID.
- Meraki times before September 2001, as sent by a device with an unset clock,
  no longer keep the message from being read.
- `<14>1 2026-12-24 10:11:12 host program: ...`, with a space in the time, as
  vCenter sends it, is read with the right host.
- A time among the values of a comma-separated list is no longer taken for the
  time of a header.

## [0.9.0] - 2026-12-25

### Upgrade notes

- **The products listed first under Added change vendor, product and event
  class ID.** Most were reported as `Linux|Syslog|...|linux.syslog`. SIEM
  rules that find them that way must use the new names.
- **A pipe in an extension value is no longer escaped**: `msg=a|b`, not
  `msg=a\|b`. See Changed.

### Security

- One large message can no longer stop a receiver that forwards over UDP
  (`--listen` or `--tail` with `--send udp://`). A record too large for a
  datagram ended the program; its long values are now cut. Anyone who could
  send to the receiver could stop it.
- A TCP receiver that runs out of file descriptors keeps going. It leaves some
  free for output files, and accepts new connections again when it can.
- With `--multiprocess`, long lines that wait for a worker no longer fill the
  memory. Only their number was limited, not their size.

### Added

- Pattern files for Azure Firewall, Cortex XDR, CrowdStrike Falcon, CyberArk
  Vault, Istio and Envoy access logs, Kubernetes audit events, PingDirectory,
  Proofpoint on Demand, Trellix ePolicy Orchestrator, Vectra and Veeam; and
  for network load balancer and Route 53 logs of AWS, DNS and firewall logs of
  Zscaler NSS in JSON, network and attack logs of the Barracuda WAF, and
  connections of Mosquitto. **These events change vendor, product and event
  class ID**: most were reported as `Linux|Syslog|...|linux.syslog`.
- A pattern file can read JSON that follows other text, such as
  `door event 7: {...}`: the record starts where the `regex` match ends.
- `--validate` and `--strict` know the CEF keys `dvcmac`,
  `destinationTranslatedZoneKey`, `parserVersion` and `parserIdentifier`.
  They were reported as "not in the ArcSight dictionary", and their values
  were not checked.
- `--syslog-header` puts a syslog header in front of each record sent with
  `--send` to `udp://` or `tcp://`, for collectors that need one:
  `<134>Jan 18 11:07:53 fw1 CEF:0|...`. Time and host are those of the event.
  In Python: `create_sender(url, syslog_header=True)`.
- `docs/cef_fields.md` says what to know when sending to ArcSight or to
  another SIEM, and lists `c6a2` and `dvcmac`.
- `docs/capacity.md` covers several inputs and destinations, speed, and limits.
  `tests/load/` holds two benchmarks that also check that no record is lost,
  one with `loggen` of syslog-ng.

### Changed

- `--tail` and `--listen` wait for a destination that is down or whose name
  cannot be resolved, and go on when it is back. They ended after four
  attempts, and at once with `udp://`. Other runs end with a message instead
  of a traceback.
- `--listen udp` asks for a larger receive buffer, so fewer lines are lost
  when many arrive at once.
- WatchGuard messages about VPN negotiations, logins and spoofed addresses
  report the address, user and verdict they state.
- FortiGate VPN and administrator events report `src` from `remip` or from
  `ui="ssh(192.0.2.1)"`, and Sophos threat events from `sourceip`.
- Cisco ASA messages 106016, 315011, 716059, 725001, 725002, 750002 and
  113005 report the address in more of their wordings, and Juniper SRX events
  whose structured data starts with `reason`.
- `sourceAddress`, `destinationPort` and other full names in a CEF record are
  written with their keys, `src` and `dpt`.
- **A pipe in an extension value is written as `|`, no longer as `\|`.** The
  CEF standard escapes pipes in the header only, so a SIEM could show the
  backslash as part of the value. Rules or parsers that look for `\|` in
  `msg`, `cs1` or another extension must look for `|`. Pipes in the header
  are escaped as before.

### Fixed

- The first record sent after a TCP destination had closed the connection was
  lost.
- A JSON record that stands directly after the host name or program of an
  RFC 5424 header, as CyberArk sends it, was cut apart and lost its start.
- `--strict` no longer rejects dates that the CEF standard allows: without a
  year, with milliseconds, or with a time zone
  (`Jan 18 2026 11:07:53.250 UTC`). Only `MMM dd yyyy HH:mm:ss` and epoch
  times passed.
- `docs/cef_fields.md` named `dmac` the MAC address of the device. It is that
  of the destination, and syslog2cef always used it that way.

## [0.8.1] - 2026-12-25

### Security

- A login name, URL or other text that a stranger chooses can no longer make
  a message of a mail, FTP, web or any other server look like an event of a
  Cisco, FortiGate, Sophos or WatchGuard device. 0.8.0 fixed this for sshd,
  sudo and su only. A device is now recognized by how its message starts,
  and `key=value` pairs after words such as "login failed for" no longer
  fill `src`, `dst` and `act`.

## [0.8.0] - 2026-12-25

### Upgrade notes

- **Palo Alto, Juniper SRX, pfSense, OPNsense and Check Point events change
  vendor, product and event class ID.** They were reported as
  `Linux|Syslog|...|linux.syslog`. SIEM rules that find them that way must
  use the new names, listed under "Firewall message fields" in the README.
  The device is in `dvchost` instead of `shost`.
- **More devices are recognized, and change vendor, product and event class
  ID the same way**: SonicWall, WatchGuard, Cisco Meraki, Cisco ISE, Citrix
  NetScaler, MikroTik, Symantec Endpoint Protection, Windows events, and the
  products under "Other products" in the README. PIX and FWSM messages are
  reported as `Cisco|ASA`. A CEF or LEEF record inside a syslog message
  keeps the vendor, product and event ID it came with.
- **The host changes for some headers** where another word was taken for it:
  a log level or time zone after an ISO timestamp, the address in brackets
  (`[2001:db8::1]` is now `2001:db8::1`), or a header added by a relay.
- **Linux, FortiGate and Sophos events carry new fields**, listed under
  Added. Rules that treat them as absent need a review.
- **IPv6 addresses from FortiGate and Sophos move** from `src` and `dst` to
  `c6a2` and `c6a3`, and the ESXi hostname is no longer in `dvc`.

### Added

- Bundled mappings for Palo Alto PAN-OS (`palo_alto`), Juniper SRX
  (`juniper_srx`), pfSense and OPNsense (`pfsense`) and Check Point
  (`checkpoint`), chosen automatically. Their records report the vendor,
  addresses, ports, protocol, action, rule, zones, NAT addresses, user,
  application and URL. These devices used to be reported as `Linux|Syslog`
  with nothing but the text. See "Firewall message fields" in the README.
- Linux records carry the addresses, ports, users, verdict and command
  stated by sshd, sudo, su, PAM and iptables/nftables/ufw messages, and the
  valid `src`, `dst`, `suser`, `act` and similar `key=value` pairs of any
  other program or unrecognized device. They used to carry only the text,
  so a SIEM could not search failed logins by address. A login name made
  to look like an address or a pair does not end up in those fields. See
  "Linux message fields" in the README.
- FortiGate and Sophos records carry what the device logged besides the
  addresses: `proto`, `suser`, `in`, `out`, the interfaces, the NAT
  addresses, the session (`externalId`), `request`, `reason` and the
  policy or rule number (`cs2`). FortiGate also reports `duser`, `dhost`
  and the attack name (`cs3`), Sophos `act` and `app`.
- Pattern files read JSON, CSV and `key=value` messages without a regex:
  `format` names the kind and `fields` the JSON key or path, pair or column
  for each field. `values` translates what a device writes (`Deny` to
  `denied`), `vendor` and `product` name it without a mapping file, and
  `contains` skips other messages cheaply. Existing files work unchanged.
  See "JSON, CSV and key=value messages" in
  [docs/patterns.md](docs/patterns.md).
- Pattern files for further products ship in `syslogcef/patterns/`, in the
  same format: AWS load balancers and CloudFront, Barracuda WAF, Blue Coat
  ProxySG, Cisco Stealthwatch and Umbrella, CoreDNS, Keycloak, Microsoft
  DHCP and IIS, Mosquitto, QNAP, Snort and Suricata, Sophos Web Appliance,
  Squid, Unbound, VMware vCenter and Zscaler. Copy one as a start for your
  own device. CONTRIBUTING.md shows where a new format goes.
  `--explain` and `--stats` name the one that matched.
- Bundled mappings for SonicWall (`sonicwall`), WatchGuard (`watchguard`),
  Cisco Meraki (`meraki`), Cisco ISE (`cisco_ise`), Citrix NetScaler
  (`netscaler`), MikroTik (`mikrotik`), Symantec Endpoint Protection
  (`symantec_ep`) and Windows events in JSON or XML (`windows`), chosen
  automatically, and `generic` for your own patterns.
- Parsers for the headers of Cisco Meraki (`meraki`) and Citrix NetScaler
  (`netscaler`), and for CEF, LEEF and PAN-OS CSV without a syslog header
  (`record`).
- A CEF or LEEF record inside a syslog message is passed on with its own
  header and extensions instead of being wrapped as text. Unescaped
  characters in it are escaped.
- Any JSON message reports the addresses, ports, protocol, user, request
  and status it states under a usual name, and so do messages of web
  servers, mail servers, name servers, FTP and VPN servers and the Linux
  audit log.
- Palo Alto decryption, tunnel, GlobalProtect, authentication, User-ID, HIP
  match, correlation and configuration logs, Check Point administrator logs
  and many further Cisco ASA and FTD messages report addresses and users.
- Over 1,300 log lines collected by other open source projects are part of the
  tests, and `tests/samples/fetch.py` checks a checkout against 62,000 more.
- Mapping files accept `"split_addresses": true`: an IPv6 address in
  `src`, `dst` or a translated address moves to the matching `c6a` key,
  since the dictionary types those keys as IPv4. All bundled mappings with
  addresses use it.
- Template fields `proto_name` (`6` becomes `TCP`) and `device_ip` (the
  host when it is an IPv4 address). Both are reserved names in pattern
  files.

### Changed

- Conversion takes 30 to 40% longer per line than in 0.7.0, since far
  more is read from each message.

### Fixed

- JSON input with extremely long numbers or extremely deep nesting converts
  in normal time and without a traceback in the log.
- Syslog headers that lost their host, program or time are read: an ISO
  timestamp with the zone apart (`10:11:12 +0100`), a priority followed by a
  space, the year after the time, a second header added by a relay, and
  RFC 5424 without a version or with `app[pid]`.
- Cisco FTD access control messages no longer add the prefilter policy to the
  name of the rule.
- A message of sshd, sudo or su is always reported as that. A login name
  that imitates a Cisco or FortiGate message used to make it look like an
  event of that device, with the addresses written in the name.
- A time with a fraction of other than three or six digits
  (`12:36:54.17`, or the nanoseconds of container logs) is read on Python
  3.9 and 3.10 too, where such lines lost their host and program.
- Container logs (`... stdout F message`) no longer report `stdout` as the
  host, and SQL Server logs no longer report `Logon` or `spid51`.
- A time in epoch seconds with a fraction (`1798107072.899`) keeps the
  fraction, which used to end up at the start of the message.
- A translated address of `0.0.0.0` or `::` is left out, since devices write
  it when there was no translation.
- A line dated 1970 or earlier, from a device whose clock was not set yet,
  is reported with the time it was converted, like a line without a
  timestamp. It used to give an `rt` that `--strict` rejects and that files
  the event decades in the past.
- A line whose header has no hostname (`Jan 15 10:20:30 filterlog[1234]:
  ...`, the default of pfSense) reports the program as the program. It was
  taken for the host, and the program and process ID were lost.
- Text inside a Palo Alto log, such as a visited URL holding
  `%ASA-6-302013:` or `src=192.0.2.1`, no longer decides which vendor the
  record names or what its `src` is.
- `--strict` no longer stops at ordinary lines from ESXi hosts, or at IPv6
  traffic from FortiGate and Sophos. ESXi records put the hostname in
  `dvc`, which takes an IPv4 address only; it is now set only when the
  host is one. The hostname is in `shost`, as before. IPv6 addresses are
  reported in `c6a2` (source) and `c6a3` (destination) instead of `src`
  and `dst`.

## [0.7.0] - 2026-12-25

### Upgrade notes

- **Upgrade if you convert logs from senders you do not control**, above
  all with `--listen`. See Security below.
- **Cisco ASA, FTD and IOS events carry new fields** (`src`, `dst`, `act`
  and others, listed under Added). SIEM rules that treat these fields as
  absent for Cisco events need a review.

### Security

- One line holding a very long token without spaces could occupy the
  converter for many seconds, because the time to look for `key=value`
  pairs grew with the square of the token's length: a 65 KB line took over
  20 seconds. Anyone able to write to a converted log or reach a
  `--listen` port could use this to delay or stop conversion. The time now
  grows in proportion to the length, a few milliseconds for the same line.
  Versions up to and including 0.6.1 are affected.

### Added

- `--mcp` serves the Model Context Protocol on standard input and output,
  so an MCP client can convert sample lines, see how each was read, test a
  pattern file, and look up bundled mappings and CEF fields while you
  develop a mapping or a pattern. It opens no file named by the client and
  no network connection. No extra package is needed.
- Cisco ASA, FTD and IOS traffic messages carry `act`, `proto`, `src`,
  `spt`, `dst`, `dpt`, `duser`, the interfaces, the access list (`cs2`),
  the NAT addresses and the connection number (`externalId`), taken from
  the message text. They used to carry only the text itself, so a SIEM
  could not search them by address. `src` is the side that opened the
  connection, also for `Built outbound`. The README lists the messages
  covered.

### Removed

- The container image's name before 0.4.1, `ghcr.io/allamiro/syslogcef`,
  is retired; its last release there was 0.4.0. Pull
  `ghcr.io/allamiro/syslog2cef`, the only name that receives releases.

### Fixed

- Cisco lines are recognized with every header IOS, NX-OS and ASA put in
  front of the `%CODE`: a message counter, an origin-id and a sequence
  number (`<189>123: rtr1: 000045: *Mar  1 18:46:11.123: %SYS-5-...`), the
  year before the month (NX-OS), the time since boot (`1d02h`), a leading
  colon (EMBLEM), or no timestamp at all. The origin-id is reported as
  `dvchost`; it used to be lost. A clock zone such as `EST` is applied to
  `rt` instead of being left at the start of the message. An ASA line
  without a timestamp no longer reports the machine running syslogcef as
  the device.
- `%ASA-session-6-305011`, the EMBLEM form with a message class, gets the
  event class ID `asa.ASA-6-305011`; it used to fall back to `syslog`.
- ISO-timestamp lines with a detached colon after the host
  (`2026-12-01T12:34:56Z fw1 : %FTD-6-...`) no longer keep the `: ` at the
  start of the message.
- journald JSON messages holding non-printable bytes, which `journalctl
  -o json` prints as an array of byte values, are decoded to text instead
  of being rendered as `[72, 101, ...]`.
- A numeric `0` in JSON `PRIORITY` or `pri` is severity 0 (emergency), CEF
  severity 10; it used to be read as missing, giving the default of 3.

### Changed

- Conversion is about a quarter faster for most formats: a lookup table
  that was rebuilt for every event is now built once.

## [0.6.1] - 2026-11-22

### Fixed

- `--tail --multiprocess` and `--listen --multiprocess` stop on Ctrl-C with
  exit status 130 instead of hanging, and leave no worker processes
  behind. Lines now reach the workers in chunks of what is already
  waiting, which also makes `--multiprocess` batch conversion several
  times faster; output order is unchanged. An input that cannot be
  iterated (a closed file) raises instead of hanging.
- A line shaped like a known format but carrying an impossible value,
  such as a timestamp offset of `-30:00`, no longer logs an ERROR with a
  traceback for every such line, which let any sender flood the log. It is
  logged at DEBUG and the next parser is tried; the line still converts.
- rsyslog `%jsonmesg%` records no longer keep the tag separator space at
  the start of the message, so the CEF name reads `GET / 200` instead of
  ` GET / 200`.

## [0.6.0] - 2026-11-21

### Upgrade notes

- **Cisco ASA, Cisco IOS and F5 events carry the device's hostname in
  `dvchost` instead of `shost`.** The syslog header host of these
  appliances is the reporting device, not the source of the traffic, so
  CEF's device field is the right place for it (#135). SIEM rules or
  parsers that read `shost` for these devices must read `dvchost`. A
  hostname longer than `dvchost`'s 100-character limit stays in `shost`,
  so no value is lost and `--strict` still accepts it. FortiGate, Sophos,
  VMware and Linux output is unchanged.

### Added

- Template fields `device_host` (the host when it fits `dvchost`) and
  `device_host_long` (the host when it is longer), for custom mappings
  that want the same split. Both are reserved names in pattern files.

### Fixed

- With a forced `--mode`, a line the parser rejects (or that makes a
  `register_parser()` function raise) no longer stops the stream. The CLI
  converts it as a raw-message event and logs one warning, then further
  rejections at DEBUG; `--stats` counts them as unrecognized. A single
  malformed datagram can no longer stop a `--listen` receiver. Library
  callers of `StreamConverter` keep the previous behavior (a
  `ParserError`) unless they pass `on_parse_error="raw"`.

## [0.5.0] - 2026-11-21

Custom parsers become a short, testable loop: pattern files can capture any
field, match just the message, use regex shorthands, choose a mapping and
carry their own examples, and `--explain`, `--stats` and `--check-patterns`
show what happened to each line. Existing pattern files and normal CEF
output are unchanged, with one exception noted under Fixed: KV and Cisco
records that name an unambiguous timezone (`timezone="CEST"`,
`04:00:47 PST`) are now dated in that zone, so their `rt` moves by the
offset compared with 0.4.x.

### Added

- Msg patterns: a pattern with `"match": "msg"` is applied to the message of
  every parsed event, whatever parser read the header, and turns its named
  groups into fields. An optional `app` key limits it to events from given
  programs (`"app": ["sshd", "sshd-session"]`). This covers the common case
  of a device whose syslog header is already understood but whose message
  text carries the values a SIEM needs, without matching the whole line.
- Line patterns keep every named group beyond `pri`, `host`, `app`, `pid`,
  `msgid`, `msg` and `ts` as a field instead of rejecting it. Captured fields
  from either kind of pattern are available to mapping templates
  (`%(src)s`), replace a same-named key=value pair from the message, and get
  the usual alias handling (`src_ip` also provides `src`).
- Regex shorthands in pattern files: `%{IP:src}`, `%{PORT:spt}`,
  `%{USER:suser}`, `%{TIMESTAMP_ISO8601:ts}` and 14 more insert a tested
  regex, captured under the given name, so common values need no
  hand-written regex. `%{NAME}` without a field name matches without
  capturing. An unknown name fails at load time and lists the known ones.
- A pattern's `mapping` key names a bundled mapping or a mapping file
  (relative to the pattern file) for the events it matches. It is validated
  at load time; `--mapping` still takes precedence.
- Pattern `examples` (`line`, `expect`, `matches`) and `--check-patterns`,
  which runs them through the normal pipeline, prints `PASS`/`FAIL` per
  example and exits 1 on any failure, so pattern files can be tested before
  a service restart or in CI.
- `--explain` prints, for each input line, the parser, the line and msg
  patterns that matched, where the mapping came from, every field available
  to mapping templates, and the resulting CEF record.
- `--stats` prints a summary to stderr when input ends: lines by parser and
  by msg pattern, and the number of lines no parser recognized with the
  first few of them. It works alongside normal output, `--output`, `--send`
  and `--explain`.
- An optional `description` key on patterns, for notes; syslogcef ignores it.
- `docs/patterns.md`, a pattern authoring guide with an OpenSSH walkthrough,
  and example files under `examples/patterns/`. The README and man page
  document the new keys and flags.

### Changed

- An unknown key in a pattern or example (for instance a misspelled
  `"exmaples"`) is still ignored, so the file keeps loading, but it is now
  logged as a warning naming the file, pattern and key, and
  `--check-patterns` reports it as a failure (`FAIL <pattern> config:
  unknown key 'exmaples'`) and exits 1.

### Fixed

- Ctrl-C (SIGINT) now stops a run, typically `--tail` or `--listen`, with
  exit status 130 instead of a `KeyboardInterrupt` traceback.
- An `app`-filtered msg pattern is chosen after a continuation line inherits
  its app, in load order, so it applies exactly as on a normal line.
- `%{IPV6}` and `%{IP}` capture IPv4-mapped addresses (`::ffff:192.0.2.1`)
  whole.
- `--tail` reads at most 100 lines per file per pass, so one busy file no
  longer starves the others; holds a half-written line until its newline
  arrives instead of emitting it as two events; and checks for a
  copy-truncate before each read, so the rewritten start of a file is no
  longer skipped.
- `--listen tcp` no longer closes a connection as idle while records it sent
  are still waiting to be read.
- `--multiprocess` keeps parsers registered with `register_parser()` in the
  worker processes, including one that replaces a file pattern's name.
  `register_parser(..., replace=True)` also removes the replaced pattern from
  auto-detection.
- A pattern `timestamp_format` containing a literal `%%Y` gets the inferred
  year instead of 1900.
- Cisco timestamp fractions longer than three digits no longer lose a
  microsecond.
- Invalid numeric KV timezone offsets (`tz=-1260`, `tz=+00:99`) are ignored
  instead of being silently normalized. Named zones in KV records and Cisco
  timestamps are applied when unambiguous; CST, IST, BST and AST stay
  unresolved.
- `--strict` timestamp validation no longer rejects English month names
  under a non-English locale.
- A plain `event_code=` field no longer routes a line to the Cisco IOS
  mapping or sets its severity; only a `%FAC-SEV-MNEMONIC` code does.
- `dvcpid` is emitted for a numeric key=value `pid=` when the header has no
  PID.
- A mapping template that cannot render an event logs one warning, then
  debug messages, instead of a warning per event.
- The Debian package restarts running `syslogcef` and `syslogcef@*` services
  on upgrade, so they run the new version.
- Releases publish the container image and PyPI only after every package
  build has succeeded, and the GitHub release waits for the image.
- Documentation: the "never aborts" guarantee applies to auto-detection (a
  forced `--mode` stops at the first line it rejects); header CR/LF are
  replaced with spaces; RPM signatures are embedded (no `.asc`); the man
  page's logrotate and `--mapping` text, the demo and the CEF 0.1 IPv4-only
  rule are corrected.

## [0.4.2] - 2026-11-21

Completes the 0.4.1 release. 0.4.1 reached PyPI and the container
registry, but its RPM build failed, so it has no GitHub release, RPM, Debian
or Alpine package, or zipapp. Use 0.4.2 for those; it contains everything in
0.4.1.

### Fixed

- The test suite passes when run from the sdist, as the RPM `%check` does.
  Three tests added with the rename read the CHANGELOG, the man page source
  and the signing keys, which the sdist does not ship; they now skip when
  those files are absent and still run in a git checkout. CI also runs the
  suite from a freshly built sdist, so this is caught before a release.

## [0.4.1] - 2026-11-21

### Changed

- The project, GitHub repository, and the RPM, Debian and Alpine packages are
  now all named `syslog2cef`, matching the PyPI distribution and removing the
  long-standing mismatch. The container image is now
  `ghcr.io/allamiro/syslog2cef`, and release artifacts are named
  `syslog2cef-X.Y.Z.*`.
- **Unchanged, deliberately:** the `syslogcef` command, the importable
  `syslogcef` Python package, the config paths (`/etc/syslogcef/`), the
  systemd unit names, the log directory and the `syslogcef` system user. An
  existing install therefore keeps working across the rename. The RPM
  carries `Provides`/`Obsoletes`, so `dnf upgrade` from the COPR repository
  migrates automatically. The Alpine package carries `provides`/`replaces`
  and the Debian package a versioned `Provides` plus `Replaces`/`Conflicts`,
  which let each take over an installed `syslogcef` when the artifact is
  installed directly — the way both are distributed. Debian has no
  `Obsoletes` equivalent, so there is no repository-driven `apt upgrade`
  migration; there is also no apt repository for this project.
- The COPR project keeps its existing name, `allamiro/syslogcef`, because
  renaming it would break every user who has already enabled it. The
  packages it builds are named `syslog2cef` from this release on.
- The signing keys keep their filenames and UID (`RPM-GPG-KEY-syslogcef`,
  `packaging/apk/syslogcef.rsa.pub`, "syslogcef release signing"): renaming
  them would invalidate verification for anyone who already imported them.

### Fixed

- `python -m syslogcef --help` reports `usage: syslogcef` instead of
  `usage: __main__.py`.

## [0.4.0] - 2026-11-21

This release changes emitted CEF in two ways that downstream SIEM content
may depend on: Cisco ASA records now carry the raw line in `cs1`, and
yearless timestamps are dated in the past (see Fixed). Review parsers or
rules that read ASA `cs1` or that relied on the previous year inference.

### Added

- `syslogcef --version` prints the version, copyright, license and author
  in the GNU format (first line `syslogcef X.Y.Z`); the version is also
  available as `syslogcef.__version__`. The man page gains `--version`,
  `--help` and a COPYRIGHT section. Conversion output is unchanged: stdout
  still carries only CEF records.
- `CITATION.cff` with software citation metadata, so GitHub offers "Cite
  this repository"; the README has a matching BibTeX entry and status badges.
- Per-version Python classifiers (3.9 to 3.14) in the package metadata.

### Fixed

- Timestamps without a year are no longer dated into the next year (#112).
  The year came from a symmetric 180-day window around the current time, so
  converting a `Jan  1` line in November produced next January. A yearless
  timestamp now takes its most recent occurrence no more than one day ahead
  of the current time, which still handles a line stamped just after
  midnight on New Year's Eve. The built-in parsers, the adaptive parser and
  custom `--patterns` share the rule, and a yearless Feb 29 resolves to the
  last leap day in the past rather than the nearest one.
- The Cisco ASA mapping no longer emits `cs1Label=rawEvent` without a `cs1`
  value (#111). Its `cs1` came from the message's key=value pairs, which most
  ASA messages do not have, so the value was dropped while the constant label
  stayed. `cs1` now carries the raw line, like every other bundled mapping.
  More generally, a custom-field label (`cs1Label`, `cn1Label`,
  `flexString1Label`, ...) is now dropped whenever its paired value resolves
  empty, so a mapping can no longer produce a label that describes nothing.
- COPR builds no longer fail after a version bump. The COPR project builds
  every push to `main` with rpkg, and the spec's `Source0` is the PyPI sdist,
  which does not exist yet when the "Bump version" commit lands on `main`
  (the release workflow publishes it a few minutes later), so every webhook
  build of a new version failed downloading it. When rpkg preprocesses the
  spec, a project macro (`packaging/rpm/rpkg.macros`, registered by
  `packaging/rpm/rpkg.conf`) now generates that tarball from the git
  checkout, so COPR builds package the pushed commit and never depend on
  PyPI. The spec is unchanged for plain `rpmbuild` and the release workflow.

## [0.3.3] - 2026-08-12

### Fixed

- Adaptive parsing no longer lets a cached hostless layout suppress hosts on
  later lines with the same reduced signature. Cached hosts now normalize
  trailing delimiters consistently, named timezone remnants are not treated
  as hosts, IP host tokens are accepted, and `ts_orig` is retained.
- Normalization now treats parsed syslog envelope metadata as authoritative
  over same-named message key/value pairs, preventing payload fields such as
  `host=` and `severity=` from changing mapped metadata. Field-name matching
  is case-insensitive while original spellings remain available.
- Key/value extraction supports escaped quotes and comma-delimited pairs
  without splitting ordinary comma-containing values.
- Python mapping dictionaries receive the same eager structural validation as
  JSON mapping files. Invalid header/extension templates, severity maps, and
  extension keys now fail clearly instead of raising during rendering or
  producing structurally invalid CEF.
- Malformed `%`-format templates are rejected when the mapping is loaded
  rather than degrading silently per event. Previously a template such as
  `%{msgid}` or a literal `100% clean` rendered as an empty string, which
  fell a header back to its default or dropped an extension without any
  indication in the output. Use `%%` for a literal percent sign. Templates
  whose syntax is valid but whose conversion a given value cannot satisfy
  (`%(dpt)d` against a non-numeric field) still degrade gracefully at render
  time, so a malformed mapping can no longer be discovered only after
  millions of records have been written.
- Case normalization of canonical CEF keys no longer depends on the order
  fields appear in a message: an explicitly lowercase `deviceexternalid=`
  now wins over `DEVICEEXTERNALID=` in either order.
- A record with no recognized envelope timestamp no longer hides a payload
  `ts_orig=` value: an empty envelope timestamp counts as absent rather
  than overwriting the message field.
- Comma-delimited key/value streams of short values (`a=1, b=2, c=3`) are
  still detected as key/value records now that separators are excluded from
  matched values.
- More named timezone abbreviations (BST, IST, JST, KST, AEST, MSK, NZDT,
  SAST and similar) are rejected as adaptive hostnames. Abbreviations that
  double as ordinary words (WEST, CAT, EAT, ART) are deliberately still
  accepted, since dropping a genuine short hostname is the worse failure.
- A hostname followed by a multi-character delimiter (`host::`, `host:,`)
  is recognized again on both the analysis and cached adaptive paths.
- Mapping validation runs once per stream instead of once per record, so a
  malformed mapping is reported when `StreamConverter` is constructed and
  long runs do not re-validate templates for every event.

### Changed

- **Behavior change.** A mapping with a malformed template is now a
  configuration error (`ValueError`) instead of being tolerated with
  degraded output. All bundled mappings validate cleanly; a custom mapping
  that relied on the previous silent fallback must quote literal percent
  signs as `%%`.

## [0.3.2] - 2026-08-12

### Fixed

- The syslog HOSTNAME now maps to `shost` (source host) instead of
  `dhost` (destination): the host that emitted a syslog line is the
  event's source, not a destination. `dhost` stays reserved for
  network-specific logs whose payload names a real destination. Applied
  in the bundled Linux mapping and the default mapping (`shost`, max
  1023 chars, so long RFC 5424 hostnames still pass `--strict`).
- An ordinary RFC3164 / journald-short line whose message body carries
  `key=value` pairs (containerd, dockerd, NetworkManager, systemd) is no
  longer misparsed as the kv format: the header-based parsers now run
  before the kv detector, so host/app are extracted and the syslog
  header is not leaked into the message. Genuine kv streams (Fortinet,
  Sophos) still parse as kv.

## [0.3.1] - 2026-08-11

### Fixed

- Continuation context is scoped per input source: with several input
  files (or several files tailed at once, which interleave), an
  indented line now inherits host/app/timestamp only from its own
  file's preceding event, never from another file's.
- A forced `--mode` no longer aborts on whitespace-indented
  continuation lines: with context available they inherit as in
  auto-detect mode; without context the parser error is still raised.
- `dvcpid=` is emitted only for numeric pids: RFC 5424 PROCID may be an
  arbitrary string ("worker-A"), and the CEF dictionary types dvcpid as
  an integer, so non-numeric identifiers previously produced invalid
  output that `--strict` rejected. They remain available as `%(pid)s`.

## [0.3.0] - 2026-08-11

### Added

- Event time in the CEF output: every event now carries `rt=` (epoch
  milliseconds) from the parsed timestamp, or the processing time when
  the line had no usable timestamp. The bundled Linux mapping also
  emits `dvcpid=` for the syslog tag's pid.
- Continuation-line handling for multi-line records (macOS install.log
  and system.log wrapped payloads, stack traces): whitespace-indented
  lines inherit host, program, pid, PRI, and timestamp from the
  preceding event instead of getting the local machine's hostname —
  which, inside a container, was the container ID. Available in the
  sequential CLI pipeline and as `syslogcef.StreamConverter`; not
  applied under `--multiprocess`.
- The adaptive parser now recognizes a syslog program tag
  (`app:` / `app[pid]:`) after the host token and maps it to the
  process/pid fields instead of leaving it in the message, on both the
  first-sight analysis and the cached-pattern path.

### Fixed

- Compact UTC offsets as written by macOS install.log
  (`2026-07-20 03:23:05+02`) and colonless offsets (`+0200`) parse
  correctly in the ISO syslog, rsyslog-file, and journald-ISO formats
  and in `parse_iso8601` — including on Python 3.9/3.10, where
  `fromisoformat` only accepts the `+02:00` form. Previously such
  lines fell through to the adaptive parser, which lost the hostname
  and program because the stray `+02` token blocked host detection.
- `journald_short` and `journald_iso` split `app[pid]:` tags into
  program and pid instead of reporting `opendirectoryd[69]` as the
  program name.

## [0.2.1] - 2026-08-11

### Fixed

- The standalone zipapp works again — and for the first time actually
  works on Python 3.9: `dictionary.json` was read via a filesystem path
  (broke the v0.2.0 `.pyz` build), and the mapping loader anchored
  `importlib.resources` on `__package__`, which is None under Python
  3.9's legacy zipimport. Both loaders use explicit package anchors,
  and a regression test imports the package from inside a zip archive.

## [0.2.0] - 2026-08-11

### Added

- The CEF field dictionary (`syslogcef/dictionary.json`): 176 keys with
  type, maximum length, and producer/consumer scope (including the full
  Event Consumers table and the CEF 1.2 fields), plus 56 source-field
  aliases (`srcip` -> `src`, `dstport` -> `dpt`, `user` -> `suser`,
  `rcvdbyte`/`sentbyte` -> `in`/`out`, ...) applied during
  normalization for every event — including adaptively-parsed unknown
  formats — so mappings and validation always see canonical CEF keys.

### Changed

- The built-in fallback mapping carries the raw line as `cs1` +
  `cs1Label=rawEvent` (like every bundled mapping) instead of setting
  the consumer-only `rawEvent` key, per the ArcSight dictionary rule
  that producers must not set consumer-side fields. Downstream content
  keyed on `rawEvent=` in default-mapped output must read `cs1=`.
- `--validate`/`--strict` warn (non-fatally) when producer output sets
  a consumer-side CEF key, and validate the CEF 1.2 fields' types and
  lengths; the validation table is loaded from the shared dictionary.
- A custom mapping overriding either member of the default
  `cs1`/`cs1Label` pair drops both defaults, so custom values are never
  mislabeled `rawEvent`.

## [0.1.6] - 2026-08-11

### Fixed

Eleven robustness and correctness bugs found by the new fuzzing
infrastructure (grammar-based property tests, ClusterFuzzLite, and AI
review), each with a regression test:

- The journald JSON parser claimed any JSON object: rsyslog-style
  records lost their host, message, and timestamp. It now requires
  journald-style keys and routes rsyslog-marker shapes to the rsyslog
  parser, which also gained `@timestamp`/`timereported` and `syslogtag`
  support.
- kv streams: `ts=`/`timestamp=`/`datetime=` ISO keys are parsed (was:
  only `date=`+`time=`/`eventtime=`); timestamp aliases in both kv and
  rsyslog records are tried independently, so an invalid value no
  longer masks a valid one; `ts_orig` records the value that parsed;
  out-of-range `tz=` offsets and epoch values are ignored instead of
  raising.
- Severity resolution can no longer crash or corrupt the header: a
  non-numeric kv `pri=`, Unicode digits (`severity=²`), and
  multi-thousand-digit values (Python 3.11+ int-conversion limit) all
  fall back to the default; the resolved value is validated to numeric
  0-10.
- Yearless `Feb 29` timestamps no longer crash when the converting
  host's clock is in a non-leap year, and resolve to the nearest leap
  year in time.
- Non-string JSON scalars (`"message": 123`) are coerced instead of
  crashing sanitization.

### Added

- ClusterFuzzLite coverage-guided fuzzing on every parser-touching PR,
  a structure-aware fuzz harness generating six syslog dialects, a seed
  corpus, grammar-based property tests with planted field values, and a
  ready-to-submit OSS-Fuzz kit (see `fuzz/README.md`).
- `docs/cef_fields.md`: ArcSight producer-vs-consumer rules, CEF
  version notes, and a validated sample record.

## [0.1.5] - 2026-08-11

### Added

- `--output` accepts strftime codes (e.g.
  `/var/log/syslogcef/%Y-%m-%d/events-%H.cef`); the file is reopened
  when the rendered path changes (checked at most once per second,
  rendered with an aware local time so `%z`/`%Z` work), parent
  directories are created, and templated paths always append. Codes
  are validated against a portable allowlist at startup; `%%` is a
  literal percent and keeps plain truncate/append semantics.
- `syslogcef@.service` template unit: run several independent pipelines,
  each configured by its own file in `/etc/syslogcef/conf.d/` (a
  commented `example.conf.sample` is installed). The Alpine OpenRC
  service supports the same via symlinked instances.
- Logrotate snippet (`/etc/logrotate.d/syslogcef`) for flat `.cef`
  archives, using copytruncate.
- User-defined parsers: `--patterns file.json` loads named regexes
  whose named groups map to event fields, with strptime/iso8601/epoch
  timestamps, before/after precedence, and eager startup validation;
  pattern names work as `--mode` values and per service instance via
  conf.d. From Python: `register_parser()` and `load_patterns()`.
- Property-based fuzz tests (hypothesis, `fuzz` extra) verifying the
  pipeline never crashes, emits structurally valid CEF, stays within a
  per-line time budget, and keeps the adaptive cache bounded — run on
  every change, plus a weekly 10k-example deep run and an Atheris
  harness in `fuzz/`.
- CI now lints (ruff, shellcheck, hadolint) and builds + smoke-tests
  the container image on every change; issues and pull requests are
  auto-labeled and assigned.

### Changed

- An empty `--output` value means stdout, so `OUTPUT_FILE=` in the
  service environment file logs to the journal instead of misparsing
  the following arguments; `${OUTPUT_FILE}` is expanded unsplit in the
  systemd units and quoted in the OpenRC script.
- The container image runs as numeric UID 65534 so non-root execution
  is verifiable by container runtimes.
- The RPM `%check` runs the full test suite instead of only an import
  check.

## [0.1.4] - 2026-08-11

### Fixed

- TCP listener buffers are capped at 1 MiB per connection; clients
  streaming data without newlines are dropped instead of exhausting
  memory.
- Listen-mode stdout flushes per record when redirected.
- Kafka delivery futures are observed; asynchronous failures raise on
  the next send and on close instead of being silently lost.
- The `--eps` limiter keeps full spacing after processing pauses, and
  `--eps 0` is rejected.
- Validation: IPv4-typed fields reject IPv6 (use c6a1-c6a4), the nine
  standard `oldFile*` keys are validated, and timestamps are parsed
  rather than shape-matched.
- The man page no longer claims the packaged service runs without
  root; the unit documents how to drop privileges with `User=`.

## [0.1.3] - 2026-08-11

### Added

- Network input: `--listen udp:PORT` / `tcp:PORT` turns syslogcef into a
  syslog receiver feeding the conversion pipeline directly.
- Network output: `--send udp://HOST:PORT`, `tcp://HOST:PORT` (with
  reconnect and backoff), or `kafka://BROKER:PORT/TOPIC` (via
  `pip install syslog2cef[kafka]`); `--eps` rate-limits forwarding.
  Combinable with `--output` and `--listen` for a complete
  receive-convert-forward daemon.
- CEF validation: `--validate` checks extensions against the ArcSight
  dictionary (types, lengths, IP/MAC/port/timestamp formats) and warns;
  `--strict` fails on violations. Also available via the API
  (`convert_line(..., validate=True, strict=True)`).
- Comprehensive syslogcef(1) man page covering every option with eight
  examples.
- The systemd unit carries CAP_NET_BIND_SERVICE so port 514 can be
  bound without root; the service config documents network daemon mode.

### Fixed

- Empty CEF header slots are no longer possible: header templates that
  resolve empty fall back to the default mapping template.
- kv timestamps honor numeric `tz=` offsets; native Cisco timestamps
  keep milliseconds; adaptive month-day timestamps use year-rollover
  inference; cached adaptive patterns revalidate host candidates and
  preserve empty messages.

## [0.1.2] - 2026-08-11

Validated against all 543 filebeat module test logs from elastic/beats
(103,837 lines, zero crashes).

### Fixed

- RFC3164 timestamps may include a year (`Oct 10 2018 12:34:56`), the
  format real Cisco ASA/FTD devices emit.
- Hostnames followed by a trailing or standalone colon now parse.
- Cisco `%FAC-SEV-MNEMONIC` event codes are extracted from anywhere in
  the message (IOS sequence-numbered lines), and their severity digit is
  used when the line has no PRI.
- The raw fallback parser preserves a leading `<PRI>` (Sophos XG style),
  keeping facility and severity.
- Auto-mapping routes FTD event codes to the ASA mapping and other Cisco
  codes to the IOS mapping.

## [0.1.1] - 2026-08-10

### Added

- `syslogcef(1)` man page, installed by the RPM, Debian, and Alpine
  packages.
- Multi-arch (amd64/arm64) container image published to
  `ghcr.io/allamiro/syslogcef` on each release.
- COPR repository (`allamiro/syslogcef`) building for Fedora, EPEL 9/10,
  and CentOS Stream 9/10 on x86_64 and aarch64, rebuilt automatically on
  every push.

### Fixed

- Python 3.9 compatibility: dataclasses no longer use `slots=True`
  (a Python 3.10 feature), so the declared `requires-python >= 3.9` is
  accurate again.
- EPEL 9 RPM builds use the python3.11 stack, whose setuptools supports
  PEP 621 metadata.

## [0.1.0] - 2026-08-10

Initial release.

### Added

- Python package with parsers for RFC3164, RFC5424, rsyslog (JSON and file
  formats), and systemd journal exports (JSON, short, and ISO formats), with
  automatic format detection.
- Normalization layer deriving key/value pairs, event codes, and common
  fields from raw messages.
- CEF renderer with JSON-configurable mappings; bundled mappings for Cisco
  ASA, Cisco IOS, F5, generic Linux, and VMware.
- Command line interface with stdin/file input, output file support, tail
  (follow) mode, and optional multiprocessing.
- Release packaging: PyPI distribution (as `syslog2cef`), signed RPM and
  Debian packages with a systemd service, signed Alpine APK with an
  OpenRC service, standalone executable zipapp, and source zip — all
  GPG-signed with a signed SHA256SUMS manifest.
- Test suite and GitHub Actions CI.

### Fixed

- Default Linux mapping contained an invalid template that crashed every
  conversion routed to it.
- CEF header fields are now escaped so crafted log content cannot forge
  header fields or split records.
- `--tail` now follows all given input files instead of blocking on the
  first one.

[Unreleased]: https://github.com/allamiro/syslog2cef/compare/v0.13.0...HEAD
[0.13.0]: https://github.com/allamiro/syslog2cef/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/allamiro/syslog2cef/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/allamiro/syslog2cef/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/allamiro/syslog2cef/compare/v0.9.3...v0.10.0
[0.9.3]: https://github.com/allamiro/syslog2cef/compare/v0.9.2...v0.9.3
[0.9.2]: https://github.com/allamiro/syslog2cef/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/allamiro/syslog2cef/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/allamiro/syslog2cef/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/allamiro/syslog2cef/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/allamiro/syslog2cef/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/allamiro/syslog2cef/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/allamiro/syslog2cef/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/allamiro/syslog2cef/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/allamiro/syslog2cef/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/allamiro/syslog2cef/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/allamiro/syslog2cef/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/allamiro/syslog2cef/compare/v0.3.3...v0.4.0
[0.3.3]: https://github.com/allamiro/syslog2cef/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/allamiro/syslog2cef/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/allamiro/syslog2cef/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/allamiro/syslog2cef/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/allamiro/syslog2cef/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/allamiro/syslog2cef/compare/v0.1.6...v0.2.0
[0.1.6]: https://github.com/allamiro/syslog2cef/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/allamiro/syslog2cef/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/allamiro/syslog2cef/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/allamiro/syslog2cef/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/allamiro/syslog2cef/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/allamiro/syslog2cef/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/allamiro/syslog2cef/releases/tag/v0.1.0
