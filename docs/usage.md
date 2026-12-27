# Using syslogcef

The command line, the service, the Python functions and the MCP server.
Installation and a first example are in the [README](../README.md).

## Command line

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
| `-o, --output FILE` | Write CEF lines to a file instead of stdout. Accepts strftime codes for timed files (see [Timed output files](#timed-output-files)). |
| `-a, --append` | Append to `--output` instead of truncating it (implied for templated paths). |
| `--mode MODE` | Parser override: `rfc3164`, `rfc5424`, `rsyslog_json`, `rsyslog_file`, `journald_json`, `journald_short`, `journald_iso`, `cisco_seq`, `iso_syslog`, `kv`, `meraki`, `netscaler`, `record` (CEF, LEEF or PAN-OS CSV without a syslog header), or a name from `--patterns`. Auto-detected when omitted. |
| `--mapping FILE` | Mapping JSON file. Auto-selected from message content when omitted. |
| `--patterns FILE` | Custom parser patterns (see the [pattern file guide](patterns.md)); may be repeated. |
| `--check-patterns` | Run the `examples` in every `--patterns` file, print `PASS`/`FAIL` per example (and a `FAIL` line per unknown key), and exit 1 if any fail. Takes no input. |
| `--tail` | Follow input files like `tail -f`. With `--listen` there is nothing to follow, and it changes nothing. |
| `--listen PROTO:PORT` | Receive syslog over the network instead of files/stdin: `udp:514`, `tcp:5514`, `tls:6514`, or `udp:10.0.0.5:514`. |
| `--allow-from ADDRESS` | Read `--listen` messages only from this IPv4 address or network, such as `10.0.0.0/8`. May be repeated or hold several separated by commas. Without it, every sender that can reach the port is accepted, and a warning says so. |
| `--listen-cert FILE`, `--listen-key FILE` | Certificate and private key of a `tls:` receiver (see [Encrypted connections](#encrypted-connections-tls)). |
| `--listen-ca FILE` | Accept only senders with a certificate issued by an authority (CA) in this file. |
| `--send URL` | Forward CEF to `udp://HOST:PORT`, `tcp://HOST:PORT`, `tls://HOST:PORT`, or `kafka://BROKER:PORT/TOPIC` (needs the `kafka` extra). |
| `--send-ca FILE` | Trust the authorities (CA chain) in this file for `tls://`, instead of those of the system. |
| `--send-verify WHAT` | What to check about a `tls://` destination: `full` (certificate chain and host name, the default), `ca` (the chain only; needs `--send-ca`), or `none`. |
| `--send-cert FILE`, `--send-key FILE` | Certificate and private key to present to a `tls://` destination that asks for them. |
| `--syslog-header` | Put a syslog header with the time and host of the event in front of each record sent with `--send` to `udp://`, `tcp://` or `tls://`, for collectors that need one. |
| `--eps N` | Rate-limit `--send` to at most N events per second. |
| `--multiprocess` | Convert lines using a process pool. |
| `--pool-size N` | Worker count for `--multiprocess` (default: CPU count minus one). |
| `--validate` | Check CEF extensions against the ArcSight dictionary; violations are logged as warnings. |
| `--strict` | Like `--validate`, but exit with an error on type or length violations. For checking files and mappings: with `--listen` or `--tail`, one long message would end the run. |
| `--explain` | Print, per input line, the parser, matched patterns, mapping, all fields, and the CEF record instead of bare CEF. Not with `--output`, `--send`, or `--multiprocess`. |
| `--stats` | After input ends, print line counts by parser and by msg pattern, plus the first unmatched lines, to stderr. Not with `--multiprocess`. |
| `--mcp` | Serve the Model Context Protocol on stdin/stdout (see [MCP Server](#mcp-server)). Combines with `--patterns` and `--log-level` only. |
| `--log-level LEVEL` | Python logging level (default `WARNING`). |
| `--version` | Print the version, copyright, license and author, then exit. |

`python -m syslogcef` is equivalent to the `syslogcef` entry point.

## Encrypted connections (TLS)

Receiving and sending can each use TLS, on any port. 6514 is the usual one for
syslog. All files are in PEM format, and every one of them is your choice:

```bash
# Receive over TLS, only from senders with a certificate of our own authority,
# and forward over TLS with full verification
syslogcef \
  --listen tls:6514 \
  --listen-cert /etc/syslogcef/tls/receiver.pem \
  --listen-key  /etc/syslogcef/tls/receiver.key \
  --listen-ca   /etc/syslogcef/tls/ca-chain.pem \
  --send tls://siem.example.com:6514 \
  --send-ca     /etc/syslogcef/tls/siem-ca-chain.pem \
  --send-cert   /etc/syslogcef/tls/sender.pem \
  --send-key    /etc/syslogcef/tls/sender.key
```

Choose how much is verified:

| You want | Receiving (`--listen tls:PORT`) | Sending (`--send tls://HOST:PORT`) |
| --- | --- | --- |
| Full verification with your own authority | `--listen-ca FILE`: senders need a certificate | `--send-ca FILE` |
| Full verification with the authorities of the system | | Nothing more; this is the default |
| The certificate chain, but not the host name | | `--send-ca FILE --send-verify ca` |
| Encryption without verification | Leave `--listen-ca` out | `--send-verify none` |

Without verification nobody can read along, but anyone could pose as the other
side. Use it for tests, and `--allow-from` to limit who may send to a receiver
that does not ask for certificates.

- **Certificate files** hold the certificate first and then the intermediate
  ones. The private key may be in the same file; then leave out `--listen-key` or
  `--send-key`. It must not have a passphrase.
- **CA files** hold one or more authorities: the root, and any intermediate that
  the other side does not send itself. The host name in `--send` must be one of
  the names or addresses in the certificate of the destination
  (`subjectAltName`); the name in its subject alone is not enough.
- **`--send-verify ca`** needs `--send-ca`: without the host name, only an
  authority of your own tells the destination from others.
- **New certificates** are read at the start, so restart syslogcef after you
  renew them.
- **TLS 1.2 or newer** is required on both sides.
- **A connection that is cut** in the middle of a message leaves no half
  event: over TLS the rest counts only when the sender closed the connection.
- **Messages** may end with a newline or state their length in front, as RFC 5425
  has it. Both are recognized. Records are sent with a newline.

A wrong file, or a certificate option without `tls`, ends the run at the start
with a message that names it. To see what a receiver does, connect to it:

```bash
echo '<13>Oct 11 22:14:15 web1 app: test' |
  openssl s_client -quiet -no_ign_eof -connect receiver.example.com:6514 -CAfile ca-chain.pem \
    -cert sender.pem -key sender.key
```

One process listens on one port and sends to one destination. For several, run
[one instance for each](#multiple-pipelines-one-input-per-output), each with
its own port and certificates.

`--send` speaks syslog, not HTTPS. For a collector that takes events over
HTTPS only, write to a file or to Kafka and let its agent pick them up.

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
`--listen`, `--allow-from`, `--send`, the [TLS options](#encrypted-connections-tls), `--syslog-header`, `--eps`, `--validate`, `--strict`,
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

[docs/capacity.md](capacity.md) says how many lines per second to expect,
what happens when more arrive or a destination is down, and which limits
apply.

See [packaging/rpm/](../packaging/rpm/) for the spec file and build
instructions, including GPG signing of the RPM.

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

Load pattern files, or register a parser function for what a regex cannot
express:

```python
from syslogcef import register_parser, load_patterns

load_patterns("patterns.json")               # same file format
register_parser("marker", my_parse_fn)       # fn(line) -> ParsedEvent | None
```

Bundled mappings are importable from `syslogcef.mappings` (`CHECKPOINT`,
`CISCO_ASA`, `CISCO_IOS`, `CISCO_ISE`, `F5`, `FORTINET`, `GENERIC`,
`JUNIPER_SRX`, `LINUX`, `MERAKI`, `MIKROTIK`, `NETSCALER`, `PALO_ALTO`,
`PFSENSE`, `SONICWALL`, `SOPHOS`, `SYMANTEC_EP`, `VMWARE`, `WATCHGUARD`,
`WINDOWS`, or `load_mapping(name)`).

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
