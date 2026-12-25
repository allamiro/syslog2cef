"""Palo Alto, Juniper SRX, pfSense/OPNsense and Check Point messages.

:func:`read` recognizes a message by its structure and returns the bundled
mapping for it with the values the device logged, under CEF key names.

These devices log text chosen by the people behind them, such as the URLs
they visit. So the message is taken apart by its own syntax (CSV,
structured data, ``key:"value";``) and nothing inside a value is looked at.
"""

from __future__ import annotations

import csv
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .fields import load_fields
from .validation import valid_fields

Fields = Dict[str, Optional[str]]

# Every CEF key a reader may fill. A key it leaves empty was not in the log.
FIELD_NAMES = (
    "src", "spt", "dst", "dpt", "proto", "act", "suser", "duser", "in", "out", "cat", "reason", "request",
    "fname", "dvc", "externalId", "deviceDirection", "deviceInboundInterface", "deviceOutboundInterface",
    "sourceTranslatedAddress", "sourceTranslatedPort", "destinationTranslatedAddress", "destinationTranslatedPort",
    "smac", "dmac", "shost", "dhost", "requestMethod", "deviceExternalId",
    "dvchost", "sproc", "dproc", "outcome",
)
# Further values, for the header and the custom strings of the mappings. The
# logged application is "app_name" since "app" is the syslog program name.
EXTRA_NAMES = ("app_name", "event_code", "event_name", "rule", "source_zone", "destination_zone", "threat", "command")

# Placeholders for "no value", per vendor syntax below.
_NOTHING = frozenset({"", "N/A", "None", "UNKNOWN", "unknown-user", "unset", "-"})

_DEVICES = load_fields("devices")


def pick(pairs: Mapping[str, Any], names: Mapping[str, Any]) -> Fields:
    """Fill each field from the first of its names that has a value."""
    fields: Fields = {}
    for field, sources in names.items():
        for source in sources if isinstance(sources, list) else (sources,):
            value = pairs.get(source)
            if value is not None and value not in _NOTHING:
                fields[field] = str(value)
                break
    return fields


def _drop_untranslated(fields: Fields) -> None:
    """Drop NAT values that say there was no NAT: zero, or the real address."""
    for side, address, port in (("source", "src", "spt"), ("destination", "dst", "dpt")):
        mapped, mapped_port = fields.get(f"{side}TranslatedAddress"), fields.get(f"{side}TranslatedPort")
        same = mapped == fields.get(address) and mapped_port in (fields.get(port), None, "", "0")
        if mapped in (None, "", "0.0.0.0", "::") or same:
            fields.pop(f"{side}TranslatedAddress", None)
            fields.pop(f"{side}TranslatedPort", None)
        elif mapped_port == "0":
            del fields[f"{side}TranslatedPort"]


# -- Palo Alto PAN-OS: CSV, positions from "Syslog Field Descriptions" --------

# Text in brackets or quotes before the first comma is another program's.
_PAN_RE = re.compile(r"[\w.:-]{0,32},\d{4}[/-]\d\d[/-]\d\d[ T]\d\d:\d\d:\d\d(?:\.\d{1,9})?Z?,[^,]{0,32},(?P<type>[A-Z][A-Z0-9-]{2,31}),(?P<subtype>[^,]{0,64}),")
_PAN_LAYOUTS: Mapping[str, Mapping[str, Any]] = _DEVICES["palo_alto"]


def _read_pan(msg: str, match: "re.Match[str]") -> Fields:
    kind, subtype = match.group("type"), match.group("subtype")
    fields: Fields = {"event_code": f"{kind}.{subtype}" if subtype else kind, "event_name": f"{kind} {subtype}".rstrip()}
    layout = _PAN_LAYOUTS.get(kind)
    if layout is None:
        return fields
    try:
        values = next(csv.reader([msg]))
    except (csv.Error, StopIteration):
        return fields
    for name, columns in layout.items():
        for column in columns if isinstance(columns, list) else (columns,):
            if column <= len(values) and values[column - 1]:
                fields[name] = values[column - 1]
                break
    if kind == "THREAT" and len(values) > 31:
        fields["request" if subtype == "url" else "fname"] = values[31]
    _drop_untranslated(fields)
    return fields


# -- Juniper SRX: RFC 5424 structured data --------------------------------------

_SRX_KEYS: Mapping[str, Any] = _DEVICES["juniper_srx"]["fields"]
_SRX_ACTIONS: List[List[str]] = _DEVICES["juniper_srx"]["actions"]


# The other programs name the platform too: "junos@2636.1.1.1.2.40".
_JUNOS_ID_RE = re.compile(r"junos@\d{1,10}\.\d")
_SRX_BARE_RE = re.compile(r'[\[ ]([a-z][a-z0-9-]{1,63})="([^"]*)"')


def _read_srx(msgid: str, sd: Mapping[str, Any]) -> Fields:
    # Flattened as "junos@2636.1.1.1.2.40.source-address".
    fields = pick({key.rpartition(".")[2]: value for key, value in sd.items() if key.startswith("junos@")}, _SRX_KEYS)
    fields.update(event_code=msgid, event_name=msgid)
    if msgid.startswith("KMD_PM_SA_"):
        # A tunnel; its first argument is the direction of the traffic.
        ends = {key.rpartition(".")[2]: str(value) for key, value in sd.items()}
        near, far = ends.get("local-address"), ends.get("remote-address")
        if ends.get("argument1") in ("inbound", "outbound"):
            fields["src"], fields["dst"] = (near, far) if ends["argument1"] == "outbound" else (far, near)
    if "act" not in fields:
        fields["act"] = next((act for part, act in _SRX_ACTIONS if part in msgid), None)
    _drop_untranslated(fields)
    return fields


# The same events in the older text format: "session created
# 192.0.2.1/1024->198.51.100.1/80 ...". What follows the translated pair
# differs between releases, except that the protocol is the first number
# after the NAT rule names.
_SRX_ENDPOINTS = r"(?P<{0}>[0-9A-Fa-f:.]{{2,45}})/(?P<{1}>\d{{1,5}})->(?P<{2}>[0-9A-Fa-f:.]{{2,45}})/(?P<{3}>\d{{1,5}})"
_SRX_FLOW_RE = re.compile(
    r"(?:RT_FLOW:? )?(?:RT_FLOW_SESSION_\w{1,32}: )?session (?P<event>created|closed|denied)(?: (?P<reason>[^:]{1,64}):)? "
    + _SRX_ENDPOINTS.format("src", "spt", "dst", "dpt")
    + r"(?: 0x[0-9a-f]{1,8})? (?P<app_name>\S{1,64})(?P<rest>.*)$",
    re.DOTALL,
)
_SRX_NAT_RE = re.compile(
    r" " + _SRX_ENDPOINTS.format("sourceTranslatedAddress", "sourceTranslatedPort", "destinationTranslatedAddress", "destinationTranslatedPort")
    + r"(?: 0x[0-9a-f]{1,8})?(?: [^\s\d]\S{0,63}){0,6}? (?P<proto>\d{1,3}) (?P<rule>\S{1,128}) (?P<source_zone>\S{1,64}) (?P<destination_zone>\S{1,64})(?:\s|$)"
)
_SRX_DENIED_RE = re.compile(r" (?P<proto>\d{1,3})\(\d{1,3}\) (?P<rule>\S{1,128}) (?P<source_zone>\S{1,64}) (?P<destination_zone>\S{1,64})(?:\s|$)")
_SRX_SCREEN_RE = re.compile(
    r"(?:RT_IDS:? )?(?:(?P<code>RT_SCREEN_\w{1,32}): )?(?P<threat>[A-Za-z][^:!]{1,64})! source: (?P<source>[0-9A-Fa-f:.]{2,51}), "
    r"destination: (?P<destination>[0-9A-Fa-f:.]{2,51}), (?:protocol-id: (?P<proto>\d{1,3}), )?"
    r"zone name: (?P<source_zone>[^,]{1,64}), interface name: (?P<deviceInboundInterface>[^,]{1,64}), action: (?P<act>[\w-]{1,32})"
)


def _read_srx_text(msg: str) -> Optional[Fields]:
    match = _SRX_FLOW_RE.match(msg)
    if match:
        fields: Fields = match.groupdict()
        event, rest = fields.pop("event") or "", fields.pop("rest") or ""
        fields["event_code"] = "RT_FLOW_SESSION_" + {"created": "CREATE", "closed": "CLOSE", "denied": "DENY"}[event]
        fields["event_name"] = f"session {event}"
        fields["act"] = {"created": "permitted", "denied": "denied"}.get(event)
        detail = (_SRX_DENIED_RE if event == "denied" else _SRX_NAT_RE).match(rest)
        if detail:
            fields.update(detail.groupdict())
        if fields.get("app_name") in _NOTHING:
            del fields["app_name"]
        _drop_untranslated(fields)
        return fields
    match = _SRX_SCREEN_RE.match(msg)
    if match:
        fields = match.groupdict()
        fields["event_code"] = fields.pop("code") or "RT_SCREEN"
        fields["event_name"] = fields["threat"]
        for name, port in (("source", "spt"), ("destination", "dpt")):
            address = fields.pop(name) or ""
            head, colon, tail = address.rpartition(":")
            if colon and "." in head and tail.isdigit():
                address, fields[port] = head, tail
            fields["src" if name == "source" else "dst"] = address
        return fields
    return None


# -- pfSense and OPNsense: filterlog CSV ----------------------------------------

_PF_RE = re.compile(r"[^,]{0,16},[^,]{0,16},[^,]{0,128},(?P<label>[^,]{0,64}),(?P<iface>[^,]{0,64}),[^,]{0,32},(?P<act>[a-z][^,]{0,31}),(?P<dir>in|out),(?P<version>[46]),")
_PF_ACTIONS = {"pass": "permitted", "block": "denied"}


def _read_filterlog(msg: str, match: "re.Match[str]") -> Fields:
    values = msg.split(",", 24)
    inbound = match.group("dir") == "in"
    act = match.group("act")
    fields: Fields = {
        "event_code": act,
        "event_name": f"filterlog {act}",
        "act": _PF_ACTIONS.get(act, act),
        # The tracking ID of pfSense, or the rule label of OPNsense, which
        # is "0" when the system could not provide it.
        "rule": match.group("label") if match.group("label") != "0" else values[0],
        "deviceDirection": "0" if inbound else "1",
        "deviceInboundInterface" if inbound else "deviceOutboundInterface": match.group("iface"),
    }
    # IPv4 puts the protocol number before its name, IPv6 after.
    proto, addresses = (16, 18) if match.group("version") == "4" else (12, 15)
    values += [""] * (addresses + 4 - len(values))
    fields["proto"] = values[proto]
    fields["src"], fields["dst"] = values[addresses], values[addresses + 1]
    if values[proto].lower() in ("tcp", "udp"):
        fields["spt"], fields["dpt"] = values[addresses + 2], values[addresses + 3]
    return fields


# -- Check Point Log Exporter: [key:"value"; key:"value"] -----------------------

_CP_PAIR_RE = re.compile(r'\s*(?P<key>[^\s:";]{1,128})::?"(?P<value>(?:\\.|[^"\\])*)"\s*;?', re.DOTALL)
_CP_PIPES_RE = re.compile(r"time=\d{10}\|hostname=")
_CP_KEYS: Mapping[str, Any] = _DEVICES["checkpoint"]


def _read_checkpoint(msg: str) -> Optional[Fields]:
    pairs: Dict[str, str] = {}
    position = 1
    while True:
        match = _CP_PAIR_RE.match(msg, position)
        if match is None:
            break
        # Layered rules repeat keys; the first layer is the one that counts.
        pairs.setdefault(match.group("key"), re.sub(r"\\(.)", r"\1", match.group("value"), flags=re.DOTALL).strip())
        position = match.end()
    return _checkpoint_fields(pairs) if pairs else None


def _read_checkpoint_pipes(msg: str) -> Optional[Fields]:
    """The "splunk" format of Log Exporter: ``time=...|hostname=...|product=...``."""
    pairs: Dict[str, str] = {}
    for part in msg.split("|"):
        key, equals, value = part.partition("=")
        if equals:
            pairs.setdefault(key.strip(), value.strip())
    if not {"product", "action", "origin"} & pairs.keys():
        return None
    return {**_checkpoint_fields(pairs), "host": pairs.get("hostname")}


def _checkpoint_fields(pairs: Mapping[str, str]) -> Fields:
    fields = pick(pairs, _CP_KEYS)
    if fields.get("proto") in ("0", "4294967295"):
        del fields["proto"]
    if fields.get("proto") not in ("6", "17", "132", "TCP", "UDP", "SCTP"):
        # Other protocols have no ports; "service" is then a placeholder.
        fields.pop("spt", None)
        fields.pop("dpt", None)
    if pairs.get("ifname"):
        inbound = pairs.get("ifdir") != "outbound"
        fields["deviceInboundInterface" if inbound else "deviceOutboundInterface"] = pairs["ifname"]
    name = " ".join(filter(None, (pairs.get("product"), pairs.get("action"))))
    fields["event_name"] = name or "log"
    fields["event_code"] = (pairs.get("action") or "log").replace(" ", "")
    _drop_untranslated(fields)
    return fields


def read(app: Optional[str], msgid: Optional[str], sd: Mapping[str, Any], msg: str) -> Optional[Tuple[str, Dict[str, str]]]:
    """Return ``(bundled mapping name, fields)``, or ``None`` for other messages."""
    vendor: str
    fields: Optional[Fields]
    if app == "filterlog":
        match = _PF_RE.match(msg)
        vendor, fields = "pfsense", _read_filterlog(msg, match) if match else None
    elif app == "CheckPoint" and msg.startswith("["):
        vendor, fields = "checkpoint", _read_checkpoint(msg)
    elif sd and any("@2620." in key if app == "CheckPoint" else key.startswith("Fields@1.3.6.1.4.1.2620.") for key in sd):
        vendor, fields = "checkpoint", _checkpoint_fields({key.rpartition(".")[2]: str(value) for key, value in sd.items()})
    elif msg.startswith("time=") and _CP_PIPES_RE.match(msg):
        vendor, fields = "checkpoint", _read_checkpoint_pipes(msg)
    elif msgid and app and any(key.startswith("junos@") and (app.startswith("RT_") or _JUNOS_ID_RE.match(key)) for key in sd):
        vendor, fields = "juniper_srx", _read_srx(msgid, sd)
    elif msgid and app and app.startswith("RT_") and msg.startswith(('[source-address="', '[reason="')):
        # Some releases leave the ID of the structured data out.
        found = dict(_SRX_BARE_RE.findall(msg))
        vendor, fields = "juniper_srx", _read_srx(msgid, {f"junos@.{key}": value for key, value in found.items()})
    elif (app or "").startswith(("RT_FLOW", "RT_IDS")) or msg.startswith(("RT_FLOW", "RT_IDS")):
        vendor, fields = "juniper_srx", _read_srx_text(msg)
    else:
        if app is None and msg.startswith("- "):
            # Where the program name would stand.
            msg = msg[2:]
        match = _PAN_RE.match(msg)
        vendor, fields = "palo_alto", _read_pan(msg, match) if match else None
    return None if fields is None else (vendor, tidy(fields))


def tidy(fields: Fields) -> Dict[str, str]:
    """Drop what does not fit its CEF key, and ports that are not ports."""
    if (fields.get("proto") or "").lower() in ("1", "58", "icmp", "ipv6-icmp", "icmp6"):
        # What stands in the port fields is an ICMP type, code or identifier.
        for name in ("spt", "dpt", "sourceTranslatedPort", "destinationTranslatedPort"):
            fields.pop(name, None)
    if fields.get("externalId") == "0":
        del fields["externalId"]
    return valid_fields(fields)


__all__: List[str] = ["EXTRA_NAMES", "FIELD_NAMES", "pick", "read", "tidy"]
