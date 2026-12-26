# Mapping files and field names

A mapping decides which CEF header and extension fields a record gets.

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
  named groups captured by pattern files (see the [pattern file guide](patterns.md)).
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
See [docs/cef_fields.md](cef_fields.md) for every CEF key, and for what to
know when sending to ArcSight or to another SIEM.

## Field Dictionary

`syslogcef/dictionary.json` is the single source of truth for CEF field
knowledge, derived from the ArcSight Extension Dictionary (see
[docs/cef_fields.md](cef_fields.md)):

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
