# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.12.x  | Yes       |
| < 0.12  | No        |

Only the latest minor release series receives security fixes.

## Reporting a Vulnerability

Please do not report security vulnerabilities through public GitHub issues.

Preferred: use GitHub private vulnerability reporting — go to the repository's
Security tab and choose "Report a vulnerability". Alternatively, email the
maintainer at allamiro@gmail.com with the subject line "syslog2cef security".

Include as much of the following as you can:

- A description of the issue and its impact.
- Steps to reproduce, ideally with a sample log line and the command or API
  call used.
- The version or commit you tested against.

You can expect an acknowledgement within 7 days. Once a fix is available, the
vulnerability will be disclosed in the release notes and, where appropriate,
a GitHub security advisory. Please allow time for a fix to be released before
public disclosure.

## Threat Model

syslog2cef treats **all log content as untrusted input**, whether it arrives
from a file, standard input, or the network.

### CEF output integrity

- Values placed into CEF extension fields are escaped (backslash, equals
  sign, CR/LF); NUL bytes are replaced with U+FFFD. A pipe separates header
  fields only, and is not escaped in extension fields.
- Values placed into CEF header fields are escaped (backslash, pipe) and
  CR/LF are replaced with spaces, so crafted log messages cannot forge CEF
  header fields or split records.
- Malformed or unparseable lines fall back to a raw-message event instead of
  raising, so a single hostile line cannot abort a stream, including a
  `--listen` receiver. With format auto-detection (the default), a line no
  parser recognizes falls back that way. With a forced `--mode`, a line the
  parser rejects is still converted as a raw-message event and a warning is
  logged for the first such line (later ones at DEBUG); the quoted excerpt
  is truncated to 200 characters.
- Input that is not UTF-8, on standard input, in files or from the network,
  and JSON escapes that name half of a character become U+FFFD, so a record
  can always be written.
- `--strict` ends the run on the first value that breaks a limit of the CEF
  dictionary. A sender can cause that, so do not use it with `--listen` or
  `--tail`; `--validate` reports the same and goes on.

Reports of any bypass of the above — content that still results in header
injection, record splitting, or a crash on attacker-controlled input — are in
scope and very welcome.

### Input surfaces

- **Files / stdin** (default): the converter reads local logs and opens no
  network sockets.
- **`--listen udp:PORT` / `tcp:PORT` / `tls:PORT`** turns syslog2cef into a network
  receiver. Received bytes are **unauthenticated and attacker-controllable**.
  UDP and TCP have no encryption and no source authentication; deploy behind
  a firewall or on a trusted management network and restrict who can reach the
  port. `tls:` encrypts, and with `--listen-ca` it accepts only senders with a
  certificate of an authority you name. Without that option senders are not
  authenticated. Certificate revocation is not checked.
  Without an address the port is open on all network interfaces, so a warning
  is logged at the start. `--allow-from` names the addresses and networks that
  may send, and `--listen udp:HOST:PORT` binds one interface. The source of a
  UDP packet can be forged, and a proxy or container network can replace it
  with its own address, so `--allow-from` does not replace a firewall. The TCP
  and TLS listener bounds each connection's buffer (dropping a connection that sends
  1 MiB without a newline) and applies aggregate connection limits, but it is
  not a hardened internet-facing endpoint.
- **Custom parser patterns** (`--patterns`) are regular expressions supplied
  by the operator and run against untrusted log lines. Author them anchored
  and free of nested quantifiers to avoid catastrophic backtracking (ReDoS);
  syslog2cef validates pattern files at load but does not analyze regex
  complexity.

- **`--mcp`** answers requests from the MCP client that started it, on
  standard input and output. Its tools convert text and return the result:
  they accept bundled mapping names or mapping objects, never paths, and
  open no network connection. A regular expression the client supplies runs
  in the server process, so a badly written one can stall that session.
  Converted log text is returned to the client and stays untrusted there.

### Output / forwarding surfaces

- **`--send udp://` / `tcp://` / `tls://` / `kafka://`** forward converted CEF to a
  downstream collector. UDP and TCP forwarding is **plaintext without
  authentication**; use `tls://` or a private network. `tls://` verifies the
  certificate chain and the host name of the destination unless `--send-verify`
  says otherwise; with `none`, anyone who can intercept the connection can
  pose as the destination. Kafka security depends on the broker
  configuration you supply.

### Packaged service privilege model

- The RPM/Debian systemd units and the Alpine OpenRC service run **as root by
  default**, so they can read arbitrary log files. The units apply systemd
  sandboxing (`ProtectSystem=full` — `/usr`, `/boot`, and `/etc` read-only,
  leaving custom output paths writable — plus `PrivateDevices=yes`, a
  restricted `CapabilityBoundingSet` and `SystemCallFilter`,
  `MemoryDenyWriteExecute`, and `MemoryMax`/`TasksMax` ceilings) to limit the
  blast radius of a defect. Opt into `ProtectSystem=strict` with a
  `ReadWritePaths=` override if your output stays under a known directory.
- For least privilege, set `User=syslogcef` in a systemd drop-in (the packaged
  `syslogcef` system user is created via sysusers.d) and grant only the groups
  that can read your specific inputs (e.g. `adm`, `systemd-journal`).
  `CAP_NET_BIND_SERVICE` is retained for instances that bind ports below 1024.
- Prefer running a dedicated non-root instance for pure network-daemon mode,
  where no arbitrary local-file access is needed.
