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

from .validation import valid_fields

Fields = Dict[str, Optional[str]]

# Every CEF key a reader may fill. A key it leaves empty was not in the log.
FIELD_NAMES = (
    "src", "spt", "dst", "dpt", "proto", "act", "suser", "duser", "in", "out", "cat", "reason", "request",
    "fname", "dvc", "externalId", "deviceDirection", "deviceInboundInterface", "deviceOutboundInterface",
    "sourceTranslatedAddress", "sourceTranslatedPort", "destinationTranslatedAddress", "destinationTranslatedPort",
)
# Further values, for the header and the custom strings of the mappings. The
# logged application is "app_name" since "app" is the syslog program name.
EXTRA_NAMES = ("app_name", "event_code", "event_name", "rule", "source_zone", "destination_zone", "threat")

# Placeholders for "no value", per vendor syntax below.
_NOTHING = frozenset({"", "N/A", "None", "UNKNOWN", "unknown-user", "unset", "-"})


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

_PAN_RE = re.compile(r"[^,]{0,32},\d{4}/\d\d/\d\d \d\d:\d\d:\d\d,[^,]{0,32},(?P<type>[A-Z][A-Z0-9-]{2,31}),(?P<subtype>[^,]{0,64}),")
# Position (counted from 0) -> field, for TRAFFIC and THREAT.
_PAN_COMMON = {
    7: "src", 8: "dst", 9: "sourceTranslatedAddress", 10: "destinationTranslatedAddress", 11: "rule",
    12: "suser", 13: "duser", 14: "app_name", 16: "source_zone", 17: "destination_zone",
    18: "deviceInboundInterface", 19: "deviceOutboundInterface", 22: "externalId", 24: "spt", 25: "dpt",
    26: "sourceTranslatedPort", 27: "destinationTranslatedPort", 29: "proto", 30: "act",
}
_PAN_TRAFFIC = {**_PAN_COMMON, 32: "out", 33: "in", 37: "cat", 46: "reason"}
_PAN_THREAT = {**_PAN_COMMON, 32: "threat", 33: "cat"}


def _read_pan(msg: str, match: "re.Match[str]") -> Fields:
    kind, subtype = match.group("type"), match.group("subtype")
    fields: Fields = {"event_code": f"{kind}.{subtype}" if subtype else kind, "event_name": f"{kind} {subtype}".rstrip()}
    layout = {"TRAFFIC": _PAN_TRAFFIC, "THREAT": _PAN_THREAT}.get(kind)
    if layout is None:
        return fields
    try:
        values = next(csv.reader([msg]))
    except (csv.Error, StopIteration):
        return fields
    for position, name in layout.items():
        if position < len(values):
            fields[name] = values[position]
    if kind == "THREAT" and len(values) > 31:
        fields["request" if subtype == "url" else "fname"] = values[31]
    _drop_untranslated(fields)
    return fields


# -- Juniper SRX: RFC 5424 structured data --------------------------------------

_SRX_KEYS = {
    "source-address": "src", "source-port": "spt", "destination-address": "dst", "destination-port": "dpt",
    "nat-source-address": "sourceTranslatedAddress", "nat-source-port": "sourceTranslatedPort",
    "nat-destination-address": "destinationTranslatedAddress", "nat-destination-port": "destinationTranslatedPort",
    "protocol-id": "proto", "protocol-name": "proto", "action": "act", "username": "suser", "application": "app_name",
    "bytes-from-client": "out", "bytes-from-server": "in", "session-id-32": "externalId", "session-id": "externalId",
    "packet-incoming-interface": "deviceInboundInterface", "source-interface-name": "deviceInboundInterface",
    "destination-interface-name": "deviceOutboundInterface", "policy-name": "rule",
    "source-zone-name": "source_zone", "source-zone": "source_zone",
    "destination-zone-name": "destination_zone", "destination-zone": "destination_zone",
    "attack-name": "threat", "url": "request", "category": "cat", "reason": "reason",
}
_SRX_ACTIONS = (("_SESSION_CREATE", "permitted"), ("_SESSION_DENY", "denied"), ("_PERMITTED", "permitted"), ("_BLOCKED", "denied"))


def _read_srx(msgid: str, sd: Mapping[str, Any]) -> Fields:
    fields: Fields = {"event_code": msgid, "event_name": msgid}
    for key, value in sd.items():
        # Flattened as "junos@2636.1.1.1.2.40.source-address".
        name = _SRX_KEYS.get(key.rpartition(".")[2]) if key.startswith("junos@") else None
        if name and not fields.get(name) and value not in _NOTHING:
            fields[name] = str(value)
    if "act" not in fields:
        fields["act"] = next((act for part, act in _SRX_ACTIONS if part in msgid), None)
    _drop_untranslated(fields)
    return fields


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
_CP_KEYS = {
    "src": "src", "s_port": "spt", "dst": "dst", "service": "dpt", "proto": "proto", "action": "act",
    "service_id": "app_name", "user": "suser", "src_user_name": "suser", "dst_user_name": "duser", "reason": "reason",
    "resource": "request", "origin": "dvc", "rule_name": "rule", "attack": "threat", "product": "cat",
    "inzone": "source_zone", "outzone": "destination_zone",
    "xlatesrc": "sourceTranslatedAddress", "xlatesport": "sourceTranslatedPort",
    "xlatedst": "destinationTranslatedAddress", "xlatedport": "destinationTranslatedPort",
}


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
    if not pairs:
        return None
    fields: Fields = {}
    for key, name in _CP_KEYS.items():
        if pairs.get(key) and not fields.get(name):
            fields[name] = pairs[key]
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
    elif msgid and app and app.startswith("RT_") and any(key.startswith("junos@") for key in sd):
        vendor, fields = "juniper_srx", _read_srx(msgid, sd)
    else:
        match = _PAN_RE.match(msg)
        vendor, fields = "palo_alto", _read_pan(msg, match) if match else None
    if fields is None:
        return None
    if (fields.get("proto") or "").lower() in ("1", "58", "icmp", "ipv6-icmp", "icmp6"):
        # What stands in the port fields is an ICMP type, code or identifier.
        for name in ("spt", "dpt", "sourceTranslatedPort", "destinationTranslatedPort"):
            fields.pop(name, None)
    if fields.get("externalId") == "0":
        del fields["externalId"]
    return vendor, valid_fields(fields)


__all__: List[str] = ["EXTRA_NAMES", "FIELD_NAMES", "read"]
