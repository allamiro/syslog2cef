"""Fields from the text of Cisco ASA, FTD and IOS traffic messages.

These messages state addresses, ports, protocol and verdict in prose
(``Deny tcp src outside:198.51.100.7/5555 dst inside:10.2.2.2/443 by
access-group "out_in"``) rather than key=value pairs. :func:`extract_fields`
returns them under CEF key names for the message IDs listed in
``_PATTERNS``; any other message gives an empty dict.

The text is untrusted: patterns are anchored at the start of the message
and free of nested quantifiers, and an address or port is only reported
when it is a valid one, so ``--strict`` never fails on an extracted value.
"""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from typing import Dict, List, Optional, Pattern, Tuple

# An endpoint token: "outside:198.51.100.7/5555", "outside/198.51.100.7(5555)",
# "198.51.100.7(5555)" or a bare address. _endpoint() takes it apart.
_EP = r"\S{1,300}"
# Identity firewall users and mapped addresses, "(198.51.100.7/5555)(DOM\bob)".
_PARENS = r"(?:\s?\([^()]{0,300}\)){0,3}"
_MAPPED = r"(?:\s\((?P<{0}>[^()\s]{{1,300}})\))?"

_ON_INTERFACE = r"(?:.{0,200}? on interface (?P<in_if>\S{1,128}))?"


def _compile(*sources: str) -> Tuple[Pattern[str], ...]:
    return tuple(re.compile(source, re.DOTALL) for source in sources)


_CONNECTION = _compile(
    r"(?P<act>Built) (?P<dir>inbound|outbound) (?P<proto>\w{1,16}) connection (?P<conn>\d{1,20}) for "
    rf"(?P<src>{_EP})" + _MAPPED.format("src_nat") + _PARENS
    + rf" to (?P<dst>{_EP})" + _MAPPED.format("dst_nat"),
    rf"(?P<act>Teardown) (?P<proto>\w{{1,16}}) connection (?P<conn>\d{{1,20}}) for (?P<src>{_EP}){_PARENS} to (?P<dst>{_EP})",
)
_ICMP_CONNECTION = _compile(
    r"(?P<act>Built|Teardown) (?:(?P<dir>inbound|outbound) )?(?P<proto>ICMP) connection (?:\d{1,20} )?for "
    rf"faddr (?P<src>{_EP}){_PARENS} gaddr (?P<dst_nat>{_EP}) laddr (?P<dst>{_EP})",
)
_ACCESS_GROUP = _compile(
    rf"(?P<act>Deny) (?:inbound )?(?:protocol )?(?P<proto>\w{{1,16}}) src (?P<src>{_EP}){_PARENS} dst (?P<dst>{_EP})"
    r'(?:.{0,300}? by access-group "(?P<acl>[^"]{1,256})")?',
)
_FROM_TO = _compile(
    rf"(?P<act>Deny) (?:inbound )?(?P<proto>\w{{1,16}}) (?:\(no connection\) |reverse path check )?from (?P<src>{_EP}) to (?P<dst>{_EP}){_ON_INTERFACE}",
    rf"Inbound (?P<proto>\w{{1,16}}) connection (?P<act>denied) from (?P<src>{_EP}) to (?P<dst>{_EP}){_ON_INTERFACE}",
)
_TO_THE_BOX = _compile(
    rf"(?P<proto>\w{{1,16}}) (?:access|request) (?P<act>denied|permitted|discarded)(?: by ACL)? from (?P<src>{_EP}) to (?P<to_box>{_EP})",
)
_LOGIN = _compile(
    rf'Login (?P<act>denied|permitted) from (?P<src>{_EP}) to (?P<to_box>{_EP}) for user "(?P<user>[^"]{{1,256}})"',
)
_IOS_ACL = _compile(
    r"list (?P<acl>\S{1,256}) (?P<act>denied|permitted) (?P<proto>\w{1,16}) "
    rf"(?P<src>{_EP})(?: \((?P<in_if>[^()\s]{{1,128}})[^()]{{0,128}}\))? -> (?P<dst>[^\s,]{{1,300}})",
    rf"list (?P<acl>\S{{1,256}}) (?P<act>denied|permitted) (?P<src>{_EP}) ",
)
_IOS_LOGIN = _compile(
    r"Login (?P<act>failed|Success) \[user: ?(?P<user>[^\]]{0,256})\] \[Source: ?(?P<src>[^\]\s]{1,300})\] \[localport: ?(?P<dpt>\d{1,5})\]",
)

# Message ID (ASA/FTD number, or IOS facility-mnemonic) -> layouts to try.
_PATTERNS: Dict[str, Tuple[Pattern[str], ...]] = {
    "106001": _FROM_TO,
    "106006": _FROM_TO,
    "106007": _FROM_TO,
    "106014": _ACCESS_GROUP,
    "106015": _FROM_TO,
    "106021": _FROM_TO,
    "106023": _ACCESS_GROUP,
    "106100": _compile(
        r"access-list (?P<acl>\S{1,256}) (?P<act>denied|permitted|est-allowed) (?P<proto>\w{1,16}) "
        rf"(?P<src>{_EP}){_PARENS} -> (?P<dst>{_EP})",
    ),
    "302013": _CONNECTION,
    "302014": _CONNECTION,
    "302015": _CONNECTION,
    "302016": _CONNECTION,
    "302020": _ICMP_CONNECTION,
    "302021": _ICMP_CONNECTION,
    "305011": _compile(
        rf"(?P<act>Built) (?:static|dynamic) (?P<proto>\w{{1,16}}) translation from (?P<src>{_EP}){_PARENS} to (?P<nat_to>{_EP})",
    ),
    "605004": _LOGIN,
    "605005": _LOGIN,
    "710002": _TO_THE_BOX,
    "710003": _TO_THE_BOX,
    "710005": _TO_THE_BOX,
    "SEC-IPACCESSLOGP": _IOS_ACL,
    "SEC-IPACCESSLOGDP": _IOS_ACL,
    "SEC-IPACCESSLOGNP": _IOS_ACL,
    "SEC-IPACCESSLOGRP": _IOS_ACL,
    "SEC-IPACCESSLOGS": _IOS_ACL,
    "IPV6_ACL-ACCESSLOGP": _IOS_ACL,
    "IPV6_ACL-ACCESSLOGDP": _IOS_ACL,
    "SEC_LOGIN-LOGIN_FAILED": _IOS_LOGIN,
    "SEC_LOGIN-LOGIN_SUCCESS": _IOS_LOGIN,
}

# FTD connection, intrusion, file and malware events: "Key: value, Key: value".
_FTD_EVENT_IDS = frozenset({"430001", "430002", "430003", "430004", "430005"})
_FTD_KEY_RE = re.compile(r"(?:^|, )(?P<key>[A-Za-z][A-Za-z0-9_]{0,63}): ")
_FTD_KEYS = {
    "AccessControlRuleAction": "act",
    "InlineResult": "act",
    "Protocol": "proto",
    "SrcIP": "src",
    "DstIP": "dst",
    "SrcPort": "spt",
    "DstPort": "dpt",
    "IngressInterface": "deviceInboundInterface",
    "EgressInterface": "deviceOutboundInterface",
    "AccessControlRuleName": "accessList",
}

# Dictionary limits of the free-text values above (accessList is rendered in
# cs2, which allows 4000).
_FTD_MAX_LEN = {
    "act": 63,
    "proto": 31,
    "deviceInboundInterface": 128,
    "deviceOutboundInterface": 128,
    "accessList": 1023,
}

_ACTIONS = {"deny": "denied", "failed": "denied", "success": "permitted"}

_CODE_RE = re.compile(r"(?P<facility>[A-Z][A-Z0-9_]*(?:-[A-Z0-9_]+)*)-\d-(?P<mnemonic>[A-Z0-9_]+)")
_IDENTITY_RE = re.compile(r"\([^()]*[^()\d][^()]*\)$")
_PORT_RE = re.compile(r"^(?P<head>.+?)(?:/(?P<slash>\d{1,5})|\((?P<paren>\d{1,5})\))$", re.DOTALL)


# Cached: a message repeats its addresses (real and mapped), and so do the
# messages of a stream.
@lru_cache(maxsize=4096)
def _address(text: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _port(text: Optional[str]) -> Optional[str]:
    if text and len(text) <= 5 and text.isascii() and text.isdigit() and int(text) <= 65535:
        return text
    return None


def _endpoint(token: Optional[str]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Split an endpoint token into ``(interface, address, port)``.

    A part that is missing or invalid is ``None``. A name in place of the
    address (the ``names`` command) gives no address.
    """
    if not token:
        return None, None, None
    token = _IDENTITY_RE.sub("", token.rstrip(","))
    port = None
    match = _PORT_RE.match(token)
    if match:
        token, port = match.group("head"), _port(match.group("slash") or match.group("paren"))
    elif "/" in token and ":" in token:
        # A service name instead of a port number: "outside:203.0.113.1/ssh".
        token = token.rsplit("/", 1)[0]
    address = _address(token)
    if address is not None:
        return None, address, port
    # The interface name ends at the first ":" (or "/" in 106100); the rest
    # may be an IPv6 address holding more colons.
    split = re.match(r"([^:/]{1,128})[:/](.+)$", token, re.DOTALL)
    if split:
        return split.group(1), _address(split.group(2)), port
    return None, None, port


def _put_address(fields: Dict[str, str], address: Optional[str], key: str, key6: Optional[str]) -> None:
    # The dictionary types src, dst and the translated addresses as IPv4;
    # IPv6 belongs in the c6a fields (see docs/cef_fields.md).
    if address is None:
        return
    if ":" not in address:
        fields[key] = address
    elif key6:
        fields[key6] = address


def _put_translated(fields: Dict[str, str], token: Optional[str], side: str, address: Optional[str], port: Optional[str]) -> None:
    """Report the NAT address of an endpoint when it differs from the real one."""
    _iface, mapped, mapped_port = _endpoint(token)
    if mapped is None or ":" in mapped or (mapped, mapped_port) == (address, port):
        return
    fields[f"{side}TranslatedAddress"] = mapped
    if mapped_port is not None:
        fields[f"{side}TranslatedPort"] = mapped_port


def _from_match(match: "re.Match[str]") -> Dict[str, str]:
    gd = match.groupdict()
    fields: Dict[str, str] = {"act": _ACTIONS.get(gd["act"].lower(), gd["act"].lower())}
    if gd.get("proto"):
        fields["proto"] = gd["proto"].upper()
    if gd.get("conn"):
        fields["externalId"] = gd["conn"]
    if gd.get("acl"):
        fields["accessList"] = gd["acl"]
    if gd.get("user"):
        fields["duser"] = gd["user"]

    src_token, src_nat = gd.get("src"), gd.get("src_nat")
    dst_token, dst_nat = gd.get("dst"), gd.get("dst_nat")
    if gd.get("dir") == "outbound":
        # The lower-security endpoint is always written first; "outbound"
        # says the second one opened the connection.
        src_token, src_nat, dst_token, dst_nat = dst_token, dst_nat, src_token, src_nat
    src_if, src, spt = _endpoint(src_token)
    dst_if, dst, dpt = _endpoint(dst_token)
    if fields.get("proto") == "ICMP":
        # What follows an ICMP address is an identifier, not a port.
        spt = dpt = None
    if gd.get("to_box"):
        # Traffic addressed to the firewall itself: the interface named
        # with the destination is the one the packet arrived on.
        src_if, dst, dpt = _endpoint(gd["to_box"])
    if gd.get("nat_to"):
        src_nat, dst_if = gd["nat_to"], _endpoint(gd["nat_to"])[0]
    _put_address(fields, src, "src", "c6a2")
    _put_address(fields, dst, "dst", "c6a3")
    for key, value in (
        ("spt", spt),
        ("dpt", dpt if dpt is not None else _port(gd.get("dpt"))),
        ("deviceInboundInterface", gd.get("in_if") or src_if),
        ("deviceOutboundInterface", dst_if),
    ):
        if value is not None:
            fields[key] = value
    if fields.get("proto") == "ICMP":
        src_nat, dst_nat = (t.split("/", 1)[0] if t else None for t in (src_nat, dst_nat))
    _put_translated(fields, src_nat, "source", src, spt)
    _put_translated(fields, dst_nat, "destination", dst, dpt)
    return fields


def _from_ftd_event(body: str) -> Dict[str, str]:
    keys: List["re.Match[str]"] = list(_FTD_KEY_RE.finditer(body))
    fields: Dict[str, str] = {}
    for index, match in enumerate(keys):
        name = _FTD_KEYS.get(match.group("key"))
        if name is None or name in fields:
            continue
        end = keys[index + 1].start() if index + 1 < len(keys) else len(body)
        value = body[match.end():end].strip()
        if name in ("src", "dst"):
            _put_address(fields, _address(value), name, {"src": "c6a2", "dst": "c6a3"}[name])
        elif name in ("spt", "dpt"):
            port = _port(value)
            if port is not None:
                fields[name] = port
        elif value:
            value = value[:_FTD_MAX_LEN[name]]
            fields[name] = value.upper() if name == "proto" else value
    if fields.get("proto") in ("ICMP", "IPV6-ICMP"):
        # FTD reports the ICMP type and code in the port fields.
        fields.pop("spt", None)
        fields.pop("dpt", None)
    return fields


def extract_fields(code: str, msg: str) -> Dict[str, str]:
    """Return CEF fields stated in the text of the Cisco message *msg*.

    *code* is the event code without the percent sign ("ASA-6-302013",
    "SEC-6-IPACCESSLOGP"). An unknown code or unexpected text gives ``{}``.
    A teardown message does not say which side opened the connection, so its
    endpoints are reported in the order the message lists them.
    """
    match = _CODE_RE.fullmatch(code)
    if not match:
        return {}
    facility, mnemonic = match.group("facility"), match.group("mnemonic")
    is_firewall = facility in ("ASA", "FTD", "PIX")
    patterns = _PATTERNS.get(mnemonic if is_firewall else f"{facility}-{mnemonic}", ())
    is_ftd_event = is_firewall and mnemonic in _FTD_EVENT_IDS
    if not patterns and not is_ftd_event:
        return {}
    # The text starts after the first ": " that follows the code.
    start = msg.find(": ", msg.find(f"-{mnemonic}"))
    if start < 0:
        return {}
    body = msg[start + 2:].lstrip()
    if is_ftd_event:
        return _from_ftd_event(body)
    for pattern in patterns:
        found = pattern.match(body)
        if found:
            return _from_match(found)
    return {}


__all__ = ["extract_fields"]
