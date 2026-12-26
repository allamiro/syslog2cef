# Devices and their fields

Which products are recognized, and which CEF fields their messages fill. A device
that is missing needs only a [pattern file](patterns.md).

## Products described by pattern files

Products that need no code of their own are described by pattern files in
[syslogcef/patterns/](../syslogcef/patterns/), one per product. They are used
when the message fits and no other rule knows the device.

| Area | Products and what is read |
| --- | --- |
| Firewalls and network | Arista (Untangle) NG Firewall; Azure Firewall, network security groups and virtual networks; Cisco Firepower Management Center (audit), Stealthwatch; HPE Aruba CX; Infoblox (audit); Juniper firewall filters and NetScreen; pfSense web logins; Snort and Suricata; Stormshield; Trellix Network Security; Vectra; Zeek |
| Industrial networks | Claroty, Nozomi Networks |
| Web, proxy and DNS | Apache HTTP Server error logs; Barracuda WAF; Blue Coat ProxySG; Cisco Umbrella; Cloudflare Logpush (firewall, HTTP requests, Spectrum, Gateway, Access, audit, network analytics and device monitoring); CoreDNS; F5 BIG-IP ASM and Telemetry Streaming; Istio and Envoy; Menlo Security; Microsoft IIS; ModSecurity; Netskope; Sophos Web Appliance; Squid; Unbound; Zscaler (also Private Access) |
| Cloud and containers | AWS (CloudTrail, WAF, Network Firewall, load balancers, CloudFront, Route 53 with its Resolver, VPC and transit gateway flow logs, GuardDuty, Security Hub); Falco; Google Cloud (audit, DNS, firewall and flow logs); Kubernetes audit events (also from Azure); Snowflake; Wiz Defend |
| Identity and access | authentik; Cisco Duo; CyberArk Vault and Identity Security Platform; HashiCorp Vault; Ivanti (Pulse) Connect Secure; Keycloak; LastPass; Microsoft Entra ID; Okta; PingDirectory, PingFederate and PingOne; Pleasant Password Server; Teleport |
| Endpoints | Cisco Secure Endpoint; Cortex XDR; CrowdStrike Falcon; ESET PROTECT; Jamf Pro, Protect and Compliance Reporter; Microsoft Defender XDR; osquery; SentinelOne; Symantec Endpoint Security (cloud); Tanium; Trellix ePO; Trend Vision One; VMware Carbon Black Cloud |
| Mail | Cisco Secure Email Gateway (web interface); Exchange HttpProxy; Mimecast; Proofpoint on Demand; Sublime Security |
| Work and code | Atlassian audit events (organization, Jira and Confluence Cloud, Data Center); Box; Cursor (audit); GitHub; GitLab; Google Workspace; Mattermost; Slack |
| Databases and servers | Microsoft DHCP and SQL Server (logins); MongoDB; Mosquitto; MySQL (Enterprise Audit, error log and refused logins, also of MariaDB); OpenCanary; PostgreSQL; QNAP; Veeam; VMware vCenter (all events) and ESXi (shared secret) |

Any other JSON message reports the addresses, ports, user, request and
status that it states under a usual name, such as `client_ip`, `srcIp` or
`{"source": {"ip": ...}}`. The names are listed in
[syslogcef/fields/json.json](../syslogcef/fields/json.json). Request headers,
parameters and similar parts, which a client fills as it likes, are not
read.

Is your device missing? Write a pattern file for it ([guide](patterns.md)), and
consider contributing it:
[CONTRIBUTING.md](../CONTRIBUTING.md#adding-a-device-or-log-format) shows where
it goes.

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
