"""Fields from the text of Cisco ASA, FTD and IOS traffic messages.

These messages state addresses, ports, protocol and verdict in prose
(``Deny tcp src outside:198.51.100.7/5555 dst inside:10.2.2.2/443 by
access-group "out_in"``) rather than key=value pairs. :func:`extract_fields`
returns them under CEF key names for the message IDs listed in
``fields/cisco.json``; any other message gives an empty dict.

The text is untrusted: patterns are anchored at the start of the message
and free of nested quantifiers, and an address or port is only reported
when it is a valid one, so ``--strict`` never fails on an extracted value.
"""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from typing import Dict, List, Optional, Pattern, Tuple

from .fields import load_fields
from .utils import without_repeat


# What the layouts in fields/cisco.json are built from. An endpoint token is
# "outside:198.51.100.7/5555", "outside/198.51.100.7(5555)",
# "198.51.100.7(5555)" or a bare address; _endpoint() takes it apart.
_FRAGMENTS = {
    "EP": r"(?P<{0}>\S{{1,300}})",
    "EPC": r"(?P<{0}>[^\s,]{{1,300}})",
    "MAPPED": r"(?:\s?\((?P<{0}>[^()\s]{{1,300}})\))?",
    # Identity firewall users and mapped addresses, "(198.51.100.7/5555)(DOM\bob)".
    "PARENS": r"(?:\s?\([^()]{{0,300}}\)){{0,3}}",
    "ON_INTERFACE": r"(?:.{{0,200}}? on interface (?P<in_if>\S{{1,128}}))?",
}
_FRAGMENT_RE = re.compile(r"%\{([A-Z_]+)(?::(\w+))?\}")
_LAYOUTS = load_fields("cisco")
_BY_MESSAGE: Dict[str, List[str]] = {name: group["layouts"] for group in _LAYOUTS["messages"] for name in group["messages"]}


@lru_cache(maxsize=None)
def _compiled(layout: str) -> Pattern[str]:
    return re.compile(_FRAGMENT_RE.sub(lambda m: _FRAGMENTS[m.group(1)].format(m.group(2)), layout), re.DOTALL)


# FTD connection, intrusion, file and malware events: "Key: value, Key: value".
_FTD_EVENT_IDS = frozenset({"430001", "430002", "430003", "430004", "430005"})
_FTD_KEY_RE = re.compile(r"(?:^|, )(?P<key>[A-Za-z][A-Za-z0-9_]{0,63}|Prefilter Policy): ")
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
    "User": "duser",
}
# What a client sent. It may hold ", User: admin" itself, so a user behind one
# of these is not read; FTD writes the user before them.
_FTD_CLIENT_KEYS = frozenset({"UserAgent", "URL", "ReferencedHost", "HTTPReferer", "HTTP_Hostname", "HTTP_URI", "DNSQuery", "FileName", "Client", "ClientVersion"})
_FTD_NO_USER = frozenset({"No Authentication Required", "Not Found", "Unknown", "N/A"})

# Dictionary limits of the free-text values above (accessList is rendered in
# cs2, which allows 4000).
_FTD_MAX_LEN = {
    "act": 63,
    "proto": 31,
    "deviceInboundInterface": 128,
    "deviceOutboundInterface": 128,
    "accessList": 1023,
    "duser": 1023,
}

_ACTIONS = {"deny": "denied", "failed": "denied", "success": "permitted", "rejected": "denied", "successful": "permitted", "authenticated": "permitted",
            "failure": "denied", "dropping": "denied", "succeeded": "permitted", "permit": "permitted", "dropped": "denied", "shunned": "denied"}

_CODE_RE = re.compile(r"(?P<facility>[A-Z][A-Z0-9_]*(?:-[A-Z0-9_]+)*)-\d-(?P<mnemonic>[A-Z0-9_]+)")
_IDENTITY_RE = re.compile(r"\([^()]*[^()\d][^()]*\)$")
_IDENTITY_USER_RE = re.compile(r"\([\w.-]{1,64}\\([^()\\,\s]{1,256})(?:,[^()]{0,200})?\)$")
_IPV4_PORT_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})")
_HOST_NAME_RE = re.compile(r"[^:/\s]{1,128}:([A-Za-z_][\w.-]{0,254})(?:/\w{1,32}|\(\w{1,32}\))?", re.ASCII)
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
    plain = _IPV4_PORT_RE.fullmatch(token)
    if plain:
        return None, _address(plain.group(1)), _port(plain.group(2))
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
        name, rest = split.groups()
        address = _address(rest)
        if address is None and ":" in rest:
            # In multiple context mode the context comes first: "v1:outside:...".
            context, rest = rest.split(":", 1)
            name, address = f"{name}:{context}", _address(rest)
        return name, address, port
    return None, None, port


def _host_name(token: Optional[str]) -> Optional[str]:
    """The name that stands for the address in ``dmz:web-srv/443`` (the ``names`` command)."""
    match = _HOST_NAME_RE.fullmatch(_IDENTITY_RE.sub("", (token or "").rstrip(",")))
    return match.group(1) if match else None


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
    fields: Dict[str, str] = {}
    if gd.get("act"):
        fields["act"] = _ACTIONS.get(gd["act"].lower(), gd["act"].lower())
    if gd.get("proto"):
        fields["proto"] = gd["proto"].upper()
    if gd.get("conn"):
        fields["externalId"] = gd["conn"]
    if gd.get("acl"):
        fields["accessList"] = gd["acl"]
    if gd.get("user") and gd["user"] not in ("Unknown", "*****"):
        fields["duser"] = gd["user"]
    if gd.get("url"):
        fields["request"] = gd["url"]

    src_token, src_nat = gd.get("src"), gd.get("src_nat")
    dst_token, dst_nat = gd.get("dst"), gd.get("dst_nat")
    if gd.get("dir") == "outbound":
        # The lower-security endpoint is always written first; "outbound"
        # says the second one opened the connection.
        src_token, src_nat, dst_token, dst_nat = dst_token, dst_nat, src_token, src_nat
    if "duser" not in fields:
        # Identity firewall: "outside:198.51.100.7/5555(DOM\\bob)".
        identity = _IDENTITY_USER_RE.search(src_token or "")
        if identity:
            fields["duser"] = identity.group(1)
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
    for key, address, token in (("src_name", src, src_token), ("dst_name", dst, gd.get("to_box") or dst_token)):
        name = _host_name(token) if address is None else None
        if name:
            fields[key] = name
    for key, value in (
        ("spt", spt if spt is not None else _port(gd.get("spt"))),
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


def from_ftd_event(body: str) -> Dict[str, str]:
    keys: List["re.Match[str]"] = list(_FTD_KEY_RE.finditer(body))
    fields: Dict[str, str] = {}
    from_client = False
    for index, match in enumerate(keys):
        name = _FTD_KEYS.get(match.group("key"))
        from_client = from_client or match.group("key") in _FTD_CLIENT_KEYS
        if name is None or name in fields or (name == "duser" and from_client):
            continue
        end = keys[index + 1].start() if index + 1 < len(keys) else len(body)
        value = body[match.end():end].strip()
        if name in ("src", "dst"):
            _put_address(fields, _address(value), name, {"src": "c6a2", "dst": "c6a3"}[name])
        elif name in ("spt", "dpt"):
            port = _port(value)
            if port is not None:
                fields[name] = port
        elif value and not (name == "duser" and value in _FTD_NO_USER):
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
    is_firewall = facility in ("ASA", "FTD", "PIX", "FWSM", "NGIPS")
    if is_firewall:
        layouts = _BY_MESSAGE.get(mnemonic, [])
    else:
        # A switch adds the module that wrote the message: "SYS-SW1-6-LOGOUT".
        layouts = _BY_MESSAGE.get(f"{facility}-{mnemonic}") or _BY_MESSAGE.get(f"{facility.partition('-')[0]}-{mnemonic}", [])
    is_ftd_event = is_firewall and mnemonic in _FTD_EVENT_IDS
    if not layouts and not is_firewall:
        return {}
    # The text starts after the first ": " that follows the code.
    end = msg.find(f"-{mnemonic}") + len(mnemonic) + 1
    if is_firewall and msg[end:end + 1] == " " and "A" <= msg[end + 1:end + 2] <= "Z":
        # Some relays drop the colon.
        start = end
    else:
        start = msg.find(": ", end) + 1
        if start == 0:
            return {}
    body = without_repeat(msg[start + 1:].strip()).lstrip()
    if is_ftd_event:
        return from_ftd_event(body)
    if body[:1] == "%":
        # Some FTD releases write the code twice.
        body = body.partition(": ")[2].lstrip()
    # VPN and AAA messages name the user and the address in one of a few
    # ways, whatever the message ID.
    for layout in (*layouts, *(_LAYOUTS["any_firewall_message"] if is_firewall else ())):
        found = _compiled(layout).match(body)
        if found:
            return _from_match(found)
    return {}


__all__ = ["extract_fields", "from_ftd_event"]
