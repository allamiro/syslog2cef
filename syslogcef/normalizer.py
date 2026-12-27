from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, Optional, Tuple

from .cisco import extract_fields as extract_cisco_fields
from .custom import read_bundled
from .devices import read as read_device
from .dictionary import cef_keys, cef_keys_by_lower, field_aliases
from .embedded import read as read_embedded
from .firewalls import EXTRA_NAMES, read as read_firewall, tidy
from .firewalls import FIELD_NAMES as _FIREWALL_NAMES
from .linux import FIELD_NAMES, extract_fields, fields_from_pairs, is_login_program
from .parsers import ParsedEvent
from .services import is_access_log
from .utils import ensure_tzaware, is_ip, parse_key_value_pairs, sanitize_message, severity_from_word, without_repeat

logger = logging.getLogger(__name__)

_FORTINET_FROM_RE = re.compile(r"[\w-]{1,32}\(([0-9A-Fa-f:.]{2,45})\)")

_LINUX_NAMES = tuple(f"linux.{name}" for name in FIELD_NAMES)

# A device that boots without a battery-backed clock counts from 1970 until
# it reaches a time server. Such a time says nothing about when the event
# happened, and CEF takes no epoch value this small.
_EARLIEST_TIME = datetime(1971, 1, 1, tzinfo=timezone.utc)

# IANA numbers of the protocols firewalls log, by the name CEF's proto uses.
_PROTOCOL_NAMES = {
    "1": "ICMP", "2": "IGMP", "6": "TCP", "17": "UDP", "41": "IPV6",
    "47": "GRE", "50": "ESP", "51": "AH", "58": "IPV6-ICMP", "89": "OSPF",
    "103": "PIM", "112": "VRRP", "132": "SCTP",
}


@dataclass
class NormalizedEvent(ParsedEvent):
    kv: Dict[str, str] = None
    extras: Dict[str, Any] = None
    # Bundled mapping of a device recognized by the structure of its message.
    vendor: Optional[str] = None
    # The mapping of a CEF or LEEF record, which names its own vendor.
    record_mapping: Optional[Dict[str, Any]] = None
    # Name of the pattern shipped with syslogcef that read the message, if any.
    bundled_pattern: Optional[str] = None

    def __post_init__(self) -> None:
        if self.kv is None:
            self.kv = {}
        if self.extras is None:
            self.extras = {}

    def as_field_dict(self) -> Dict[str, Any]:
        timestamp = self.ts.isoformat() if self.ts else None
        base = {
            "pri": self.pri,
            "facility": self.facility,
            "severity": self.severity,
            "timestamp": timestamp,
            "ts": timestamp,
            "ts_orig": self.ts_orig,
            "host": self.host,
            "app": self.app,
            "pid": self.pid,
            "msgid": self.msgid,
            "source_hint": self.source_hint,
            "msg": self.msg,
        }
        fields: Dict[str, Any] = {}
        fields.update(self.sd)
        fields.update(self.kv)
        fields.update(self.extras)

        # Parsed envelope metadata is more trustworthy than same-named
        # key=value text inside the message. Reapply it last when present,
        # while still allowing a kv field to fill metadata absent from the
        # envelope. ``msg`` intentionally retains the established kv
        # behavior for formats that carry an inner msg="..." value.
        authoritative = {
            "pri", "facility", "severity", "timestamp", "ts", "ts_orig",
            "host", "app", "pid", "msgid", "source_hint",
        }
        for key in authoritative:
            # An absent original timestamp is represented as "" rather than
            # None, so emptiness must count as absent too: otherwise a
            # record with no recognized envelope timestamp would reapply ""
            # over a payload ts_orig= value and hide it from mappings.
            if base[key] is not None and base[key] != "":
                fields[key] = base[key]
        fields.setdefault("msg", base["msg"])
        return {k: v for k, v in fields.items() if v is not None}


def normalize(event: ParsedEvent) -> NormalizedEvent:
    ts = ensure_tzaware(event.ts)
    if ts is None or ts < _EARLIEST_TIME:
        ts = datetime.now(timezone.utc)
    # Without the space that sudo and some relays put in front of the text.
    msg = sanitize_message(event.msg).lstrip()
    # What happened is in the inner message; the record shows the whole one.
    whole, msg = msg, without_repeat(msg)
    kv = parse_key_value_pairs(msg)
    # raw_kv reflects the message's own key=value text only. Pattern
    # captures are merged in afterwards and win over the message text, so
    # mapping templates can reference them (%(src)s) and the alias pass in
    # _derive_common_fields canonicalizes them like any other field.
    raw_kv = " ".join(f"{k}={v}" for k, v in kv.items())
    # Line-pattern captures come straight from the raw line, so sanitize
    # them the same way as the message the kv pairs were parsed from.
    captured = {
        str(k): sanitize_message(str(v))
        for k, v in (getattr(event, "fields", None) or {}).items()
        if v is not None
    }
    kv.update(captured)

    extras = {
        "message_length": len(whole),
        "message_short": whole[:120],
        "raw": event.raw,
        "raw_kv": raw_kv,
        # The names a Cisco firewall writes in place of addresses. Set even
        # when empty, so that "dst_name=" in the message never shows.
        "src_name": "",
        "dst_name": "",
        # Event time as epoch milliseconds for the CEF rt field.
        "rt": str(int(ts.timestamp() * 1000)),
    }

    # dvcpid is an integer field in the CEF dictionary, but RFC 5424
    # PROCID (and kv pids) may be arbitrary strings ("worker-A"); expose
    # a numeric-only alias so mappings can emit dvcpid without tripping
    # strict validation. ASCII check: isdigit() alone accepts Unicode
    # digits that int() consumers reject. A kv pid= fills in only when the
    # header carried none, matching the envelope precedence for %(pid)s.
    pid = event.pid if event.pid is not None else kv.get("pid")
    pid = str(pid) if pid is not None else ""
    if pid.isascii() and pid.isdigit():
        extras["dvcpid"] = pid

    if event.source_hint in {"rfc3164", "rsyslog", "journald"} and event.host is None:
        extras["host"] = "localhost"

    normalized = NormalizedEvent(
        pri=event.pri,
        facility=event.facility,
        severity=event.severity,
        ts=ts,
        ts_orig=event.ts_orig,
        host=event.host,
        app=event.app,
        pid=event.pid,
        msgid=event.msgid,
        sd=dict(event.sd),
        msg=msg,
        raw=event.raw,
        source_hint=event.source_hint,
        fields=captured,
        pattern=getattr(event, "pattern", None),
        msg_pattern=getattr(event, "msg_pattern", None),
        kv=kv,
        extras=extras,
    )

    _derive_common_fields(normalized)
    login = is_login_program(normalized.app)
    _derive_firewall_fields(normalized, login)
    _derive_device_host(normalized)
    proto = normalized.kv.get("proto")
    # Set even when empty, so that "proto_name=" in the message never shows.
    extras["proto_name"] = _protocol_name(proto) if proto else ""
    embedded = None if login else read_embedded(normalized.app, msg)
    if embedded is not None:
        normalized.record_mapping, fields, severity = embedded
        extras.update(fields)
        if normalized.severity is None and severity is not None:
            normalized.severity = _syslog_severity(int(severity))
    elif normalized.vendor is None and (login or not _read_bundled_pattern(normalized)):
        _derive_linux_fields(normalized)
    normalized.msg = whole
    return normalized


# A header field can also hold the first word of a message.
_PROGRAM_RE = re.compile(r"[A-Za-z][\w./-]{0,62}")


def _read_bundled_pattern(event: NormalizedEvent) -> bool:
    found = read_bundled(event.app, event.msg.lstrip(), event.raw)
    if found is None:
        return False
    event.bundled_pattern, event.record_mapping, fields = found
    host = fields.pop("host", None)
    if host:
        event.host = host
        _derive_device_host(event)
    if event.app and _PROGRAM_RE.fullmatch(event.app):
        fields.setdefault("sproc", event.app)
    if event.pid is None:
        # "pid=" in the message may be part of a URL.
        event.extras.pop("dvcpid", None)
    captured = _captured_names(event)
    for name in _FIREWALL_NAMES + EXTRA_NAMES:
        # As above: what looked like a pair in this message is not one.
        if name not in captured:
            event.kv.pop(name, None)
    for name, value in fields.items():
        if name not in captured:
            event.kv[name] = value
    # A record that states no code or name of its own still needs both.
    event.kv.setdefault("event_code", event.bundled_pattern)
    event.kv.setdefault("event_name", event.kv["event_code"])
    event.extras["proto_name"] = _protocol_name(event.kv["proto"]) if event.kv.get("proto") else ""
    return True


def _syslog_severity(cef_severity: int) -> int:
    """The syslog level for a CEF severity, for a message without a priority."""
    return 2 if cef_severity >= 9 else 3 if cef_severity >= 7 else 4 if cef_severity >= 4 else 6


def _protocol_name(proto: str) -> str:
    return _PROTOCOL_NAMES.get(proto, proto.upper())


def _captured_names(event: NormalizedEvent) -> FrozenSet[str]:
    """CEF names of the fields a pattern file captured; these always win."""
    if not event.fields:
        return frozenset()
    aliases, canonical = field_aliases(), cef_keys_by_lower()
    names = set(event.fields)
    # A capture may be spelled SRC, externalid or srcip; resolve each the
    # way _derive_common_fields does.
    for lower in {name.lower() for name in event.fields}:
        names |= {lower, canonical.get(lower, lower), aliases.get(lower, lower)}
    return frozenset(names)


def _derive_firewall_fields(event: NormalizedEvent, login: bool) -> None:
    # The message of a login program holds names that anyone may type; only
    # the structured data next to it is the device's own.
    msg = "" if login else event.msg.lstrip()
    device = None if login else read_device(event.source_hint, event.app, msg, event.raw.lstrip())
    if device is not None:
        event.vendor, fields = device[0], tidy(device[1])
    else:
        found = read_firewall(event.app, event.msgid, event.sd, msg)
        if found is None:
            return
        event.vendor, fields = found
    if fields.get("host"):
        event.kv["host"] = fields["host"]
    captured = _captured_names(event)
    # Text such as a logged URL may hold "src=192.0.2.1". This message was
    # read by its own syntax, so what looked like a pair in it is not one.
    for name in _FIREWALL_NAMES + EXTRA_NAMES:
        if name not in captured:
            event.kv.pop(name, None)
            if name in fields:
                event.kv[name] = fields[name]


# Pairs that a login name, URL or command may hold.
_TYPED_NAMES = ("src", "spt", "dst", "dpt", "act")


def _derive_linux_fields(event: NormalizedEvent) -> None:
    """Provide the ``linux.*`` fields the Linux mapping reports.

    They are kept apart from the message's own pairs because that mapping
    also serves every unrecognized device: ``src=`` may hold anything there,
    and a login name may be written to look like a pair. Only values that
    were checked get in, so names already used by the log are cleared.
    """
    for store in (event.sd, event.kv):
        for name in _LINUX_NAMES:
            if name in store:
                del store[name]
    if "event_code" in event.kv and device_code(event):
        return
    # A JSON line that is no journal record keeps its fields in the raw text.
    raw = event.raw.lstrip() if not event.msg or event.source_hint in ("rsyslog", "journald") or not event.app else ""
    found = extract_fields(event.app, event.msg.lstrip(), raw)
    fields = dict(found) if found else {}
    if not fields and found is None:
        fields = fields_from_pairs(event.app, event.msg, event.kv)
    captured = _captured_names(event)
    if found is not None:
        # For mappings of one's own. A pair of the same name in such a message
        # is text that somebody typed.
        for name, value in fields.items():
            if value and name not in captured:
                event.kv[name] = value
        typed: Tuple[str, ...] = ()
        if is_access_log(event.msg):
            typed = _TYPED_NAMES + ("suser", "duser")
        elif is_login_program(event.app):
            # Its users may be stated as a pair: "user=root" of PAM.
            typed = _TYPED_NAMES
        for name in typed:
            if name not in captured and not fields.get(name):
                event.kv.pop(name, None)
    # What a pattern file captured wins over the built-in reading.
    for name in captured:
        if name in FIELD_NAMES and event.kv.get(name):
            fields[name] = event.kv[name]
    for name, value in fields.items():
        event.extras[f"linux.{name}"] = _protocol_name(value) if name == "proto" else value


def _effective_host(event: NormalizedEvent) -> str:
    """The value ``%(host)s`` (and so the default ``shost``) resolves to.

    Mirrors :meth:`NormalizedEvent.as_field_dict`: a parsed envelope host
    wins; otherwise the last of sd, kv and extras that carries ``host``
    (extras holds the "localhost" fallback for hostless local formats).
    """
    if event.host is not None and event.host != "":
        return str(event.host)
    for source in (event.extras, event.kv, event.sd):
        if "host" in source:
            value = source["host"]
            return "" if value is None else str(value)
    return ""


def _derive_device_host(event: NormalizedEvent) -> None:
    # Appliance mappings (ASA, IOS, F5) report the syslog host as the
    # device (dvchost) rather than the source host (shost). dvchost is
    # limited by the CEF dictionary (100 characters) while shost allows
    # 1023, and a valid RFC 5424 FQDN can be longer than 100. Expose the
    # host under exactly one of two names so a mapping can emit dvchost
    # when it fits and keep the full value in shost when it does not:
    # nothing is truncated and --strict never rejects a valid hostname.
    host = _effective_host(event)
    max_len = cef_keys()["dvchost"][1]
    fits = len(host) <= max_len
    event.extras["device_host"] = host if fits else ""
    event.extras["device_host_long"] = event.extras["src_name"] if fits else host
    # dvc takes an IPv4 address only, never a hostname.
    event.extras["device_ip"] = host if "." in host and ":" not in host and is_ip(host) else ""


def _name_fortinet_ends(kv: Dict[str, str]) -> None:
    """Give the ends of VPN and administrator events the names of traffic logs."""
    if "srcip" in kv:
        return
    for name, other in (
        ("srcip", "remip"), ("srcport", "remport"), ("dstip", "locip"), ("dstport", "locport"),
        ("srcip", "client_ip"), ("dstip", "dst_ip"),  # FortiMail
        ("srcip", "src"), ("srcip", "remote_ip"), ("srcport", "remote_port"),  # FortiMail, FortiManager
    ):
        if kv.get(other):
            kv.setdefault(name, kv[other])
    for name in ("ui", "userfrom"):
        # 'ui="ssh(192.0.2.12)"': how and from where an administrator came.
        address = _FORTINET_FROM_RE.fullmatch(kv.get(name, ""))
        if address and is_ip(address.group(1)):
            kv.setdefault("srcip", address.group(1))


def _derive_common_fields(event: NormalizedEvent) -> None:
    # Canonicalize field names via the shared dictionary (srcip -> src,
    # dstport -> dpt, user -> suser, ...). This runs for every event —
    # including kv pairs extracted from adaptive-parsed lines — so
    # mappings and validation always see canonical CEF keys. Original
    # keys are kept; an existing canonical key is never overwritten.
    # Source formats frequently vary only in field-name casing (SRCIP,
    # SrcIp, srcip). Preserve every original key, add a lowercase spelling,
    # and prefer an explicitly lowercase value when both forms are present.
    original_items = list(event.kv.items())
    for key, value in original_items:
        lower = key.lower()
        if lower not in event.kv:
            event.kv[lower] = value

    # Restore the dictionary's exact spelling for canonical camelCase CEF
    # keys (DeviceExternalId -> deviceExternalId), again without overwrite.
    canonical_by_lower = cef_keys_by_lower()
    for key in list(event.kv):
        lower = key.lower()
        canonical = canonical_by_lower.get(lower)
        if canonical is not None and canonical not in event.kv:
            # Take the folded lowercase value rather than this spelling.
            # The loop above already applied lowercase-wins precedence, so
            # an explicit deviceexternalid= beats DEVICEEXTERNALID=
            # regardless of which appeared first in the message.
            event.kv[canonical] = event.kv.get(lower, event.kv[key])

    # Sophos threat events write "sourceip" where the others write "src_ip".
    for name, other in (("src_ip", "sourceip"), ("dst_ip", "destinationip")):
        if "log_id" in event.kv and other in event.kv:
            event.kv.setdefault(name, event.kv[other])

    if ("logid" in event.kv or "log_id" in event.kv) and opens_with_pair(event):
        _name_fortinet_ends(event.kv)

    for alias, canonical in field_aliases().items():
        if canonical not in event.kv and alias in event.kv:
            event.kv[canonical] = event.kv[alias]

    cisco_code = device_code(event)
    if cisco_code and "event_code" not in event.kv:
        event.kv["event_code"] = cisco_code
    if cisco_code:
        # Pairs and pattern captures already present win over the prose.
        for key, value in extract_cisco_fields(cisco_code, event.msg).items():
            if key in ("src_name", "dst_name"):
                event.extras[key] = value
            else:
                event.kv.setdefault(key, value)

    # Cisco codes embed the severity digit (%SEC-6-IPACCESSLOGRP -> 6);
    # use it when the line carried no PRI. Only a code in Cisco syntax
    # counts: an application's own event_code=APP-0-CRASH is not severity 0.
    if event.severity is None and cisco_code:
        sev_match = re.search(r"-(\d)-", cisco_code)
        if sev_match:
            event.severity = int(sev_match.group(1))

    # Key=value formats often carry a textual level (level="notice",
    # priority=Information); use it when no PRI was present.
    if event.severity is None:
        for key in ("level", "priority", "severity"):
            word = event.kv.get(key)
            if word:
                sev = severity_from_word(word)
                if sev is not None:
                    event.severity = sev
                    break


CISCO_CODE_RE = re.compile(r"%([A-Z][A-Z0-9_]*(?:-[A-Z0-9_]+)*-\d-[A-Z0-9_]+)")
# ASA in EMBLEM format adds the message class: %ASA-session-6-305011. It is
# dropped from the code, so one event has one ID whatever the device's
# logging format.
CISCO_CLASS_CODE_RE = re.compile(r"%(ASA|FTD|PIX)-[a-z][a-z0-9_-]{0,31}-(\d-\d+)")


# What a device may write before its message: times, counters, zones, a PRI,
# a name with a digit. A word is none of these: text after one may have been
# chosen by whoever caused the message ("login failed for %ASA-...").
_HEADER_TOKEN = r"(?:(?=\S{0,64}\d)[^\s%=\"'(<]{1,65}|<\d{1,6}>:?|\*?[A-Z][a-z]{2}|[A-Z]{1,5}:?|[:\]*.]{1,3})"
_OPENING_RE = re.compile(rf"\s*(?:{_HEADER_TOKEN}\s+){{0,12}}")
# Without a program, one more word can only be the name of the device.
_OPENING_WITH_HOST_RE = re.compile(rf"\s*(?:{_HEADER_TOKEN}\s+){{0,6}}[\w.-]{{1,128}}:?\s+(?:{_HEADER_TOKEN}\s+){{0,8}}")
_PAIR_START_RE = re.compile(r"[\w-]{1,64}=")
# "client - name [time] ...": the name may be written like a device's code.
_WEB_CLIENT_RE = re.compile(r"\s*(?:[^\s%]{1,255} ){1,2}- ")


def _opens_with(event: ParsedEvent, regex: "re.Pattern[str]") -> "Optional[re.Match[str]]":
    """Match *regex* where the device's own message starts, and only there."""
    if is_login_program(event.app) or (_WEB_CLIENT_RE.match(event.msg) and is_access_log(event.msg)):
        return None
    opening = _OPENING_RE.match(event.msg)
    match = regex.match(event.msg, opening.end()) if opening else None
    if match is None and (event.app is None or event.app.isdigit()):
        opening = _OPENING_WITH_HOST_RE.match(event.msg)
        match = regex.match(event.msg, opening.end()) if opening else None
    return match


def opens_with_pair(event: ParsedEvent) -> bool:
    """Whether the message is a list of ``key=value`` pairs from its start."""
    return _opens_with(event, _PAIR_START_RE) is not None


def opens_with_product(event: ParsedEvent, regex: "re.Pattern[str]") -> bool:
    """Whether the message starts with the product name *regex* describes."""
    return _opens_with(event, regex) is not None


def device_code(event: ParsedEvent) -> Optional[str]:
    """The Cisco style code (``ASA-6-106100``, ``LINK-3-UPDOWN``) of a message.

    It stands at the start of the message, or after an inline timestamp.
    """
    if "%" not in event.msg:
        return None
    match = _opens_with(event, CISCO_CODE_RE)
    if match:
        return match.group(1)
    match = _opens_with(event, CISCO_CLASS_CODE_RE)
    if match:
        return f"{match.group(1)}-{match.group(2)}"
    return None


__all__ = [
    "NormalizedEvent",
    "normalize",
]
