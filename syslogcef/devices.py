"""Messages of further network and security devices.

SonicWall, MikroTik RouterOS, Cisco Meraki, WatchGuard Firebox, Symantec
Endpoint Protection and Cisco ISE. As in :mod:`syslogcef.firewalls`, a
message is recognized by its structure and taken apart by its own syntax.
Where text chosen by somebody else could pose as a field (a file name with
``,Remote Host IP: 192.0.2.1`` in it), a field found twice is left out.
"""

from __future__ import annotations

import re
from typing import Callable, Dict, List, Optional, Tuple

from .firewalls import pick
from .fields import load_fields
from .utils import KEY_VALUE_RE, is_ip
from .windows import read as read_windows

Fields = Dict[str, Optional[str]]

_DEVICES = load_fields("devices")

_VERDICT = re.compile(r"(?<![A-Za-z])(?:(?P<deny>BLOCK|DROP|REJECT|DENY|DENIED)|(?P<allow>ALLOW|ACCEPT))(?:ED|PED)?(?![A-Za-z])", re.IGNORECASE)


def _pairs(text: str) -> Dict[str, str]:
    """The key=value pairs of *text*; the first of each name counts."""
    pairs: Dict[str, str] = {}
    for match in KEY_VALUE_RE.finditer(text):
        value = match.group("value")
        if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
            value = value[1:-1]
        pairs.setdefault(match.group("key"), value)
    return pairs


def _verdict(text: str) -> Optional[str]:
    match = _VERDICT.search(text)
    if match is None:
        return None
    return "denied" if match.group("deny") else "permitted"


def _endpoint(text: str) -> Tuple[Optional[str], Optional[str]]:
    """Split ``192.0.2.1:80``, ``[2001:db8::1]:80`` or an address alone."""
    if is_ip(text):
        return text, None
    host, _, port = text.rpartition(":")
    host = host.strip("[]")
    return (host, port) if port.isdigit() and is_ip(host) else (None, None)


def _mac(text: Optional[str]) -> Optional[str]:
    digits = re.sub(r"[:.-]", "", text or "")
    if re.fullmatch(r"[0-9A-Fa-f]{12}", digits) and digits != "0" * 12:
        return ":".join(digits[i:i + 2] for i in range(0, 12, 2))
    return None


# -- SonicWall: id=firewall sn=... m=<event> msg="..." src=ip:port:interface ----

_SONICWALL_RE = re.compile(r"id=\S{1,64}\s+sn=[0-9A-Za-z]{4,32}\s|sn=[0-9A-Fa-f]{12}\s")


def _sonicwall_end(value: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    parts = value.split(":")
    if is_ip(value):
        return value, None, None
    return parts[0] or None, parts[1] if len(parts) > 1 else None, parts[2] if len(parts) > 2 else None


# "192.0.2.1 id=firewall sn=...": a relay put the address of the device in front.
_SONICWALL_RELAYED_RE = re.compile(r"(?P<host>\d{1,3}(?:\.\d{1,3}){3})\s+(?=id=\S{1,64}\s+sn=)")


def _read_sonicwall(app: Optional[str], msg: str) -> Optional[Fields]:
    relayed = _SONICWALL_RELAYED_RE.match(msg) if app is None else None
    if relayed:
        fields = _read_sonicwall(app, msg[relayed.end():])
        return None if fields is None else {**fields, "host": relayed.group("host")}
    if not _SONICWALL_RE.match(msg):
        return None
    pairs = _pairs(msg)
    code = pairs.get("m", "" if "pri" in pairs else "-")
    if code and not code.isdigit():
        return None
    fields: Fields = {
        "event_code": code or "event", "event_name": pairs.get("msg") or f"event {code}".rstrip(),
        "dvc": pairs.get("fw"), "deviceExternalId": pairs.get("sn"), "suser": pairs.get("usr"),
        "out": pairs.get("sent"), "in": pairs.get("rcvd"), "rule": pairs.get("rule"),
        "smac": _mac(pairs.get("srcMac")), "dmac": _mac(pairs.get("dstMac")), "cat": pairs.get("Category"),
    }
    fields["src"], fields["spt"], fields["deviceInboundInterface"] = _sonicwall_end(pairs.get("src", ""))
    fields["dst"], fields["dpt"], fields["deviceOutboundInterface"] = _sonicwall_end(pairs.get("dst", ""))
    # With IPv6 the address stands apart: "src=:28503:WAN srcV6=2001:db8::1".
    fields["src"], fields["dst"] = fields["src"] or pairs.get("srcV6"), fields["dst"] or pairs.get("dstV6")
    for side, name in (("source", "natSrc"), ("destination", "natDst")):
        fields[f"{side}TranslatedAddress"], fields[f"{side}TranslatedPort"] = _endpoint(pairs.get(name, ""))
    fields["proto"], _, fields["app_name"] = pairs.get("proto", "").partition("/")
    fields["act"] = _verdict(pairs.get("fw_action", "")) or _verdict(pairs.get("msg", ""))
    if pairs.get("dstname"):
        fields["request"] = pairs["dstname"] + pairs.get("arg", "")
    return fields


# -- MikroTik RouterOS ----------------------------------------------------------

_MIKROTIK_TOPICS = r"(?P<topics>(?:[a-z][a-z0-9-]{1,31})(?:,[a-z][a-z0-9-]{1,31}){1,5}) "
_MIKROTIK_RE = re.compile(
    rf"(?:{_MIKROTIK_TOPICS})?(?P<prefix>[^:]{{0,128}}?)(?P<chain>[\w-]{{1,64}}): in:(?P<in_if>[^,]{{1,64}}?) out:(?P<out_if>[^,]{{1,64}}), "
    r"(?:connection-mark:\S{1,64} )?(?:connection-state:\S{1,64} )?(?:src-mac (?P<smac>[0-9A-Fa-f:]{17}), )?"
    r"proto (?P<proto>[\w-]{1,32})(?: \([^)]{0,64}\))?, (?P<src>[0-9A-Fa-f:.\[\]]{2,60})->(?P<dst>[0-9A-Fa-f:.\[\]]{2,60}), "
)
_MIKROTIK_NAT_RE = re.compile(r"NAT \((?P<a>[\d.:]{7,21})->(?P<b>[\d.:]{7,21})\)->[\d.:]{7,21}, |NAT [\d.:]{7,21}->\((?P<c>[\d.:]{7,21})->(?P<d>[\d.:]{7,21})\), ")
_MIKROTIK_LOGIN_RE = re.compile(
    rf"{_MIKROTIK_TOPICS}(?:(?P<failed>login failure) for user (?P<failed_user>.{{0,256}}) from (?P<failed_src>\S{{2,64}}) via (?P<failed_app>\S{{1,32}})"
    r"|user (?P<user>.{0,256}) logged (?:in|out) from (?P<src>\S{2,64}) via (?P<app>\S{1,32}))$"
)


def _read_mikrotik(app: Optional[str], msg: str) -> Optional[Fields]:
    # The chain name ends in a colon and may have been read as the program.
    text = f"{app}: {msg}" if app and msg.startswith("in:") else msg
    match = _MIKROTIK_RE.match(text)
    if match:
        fields: Fields = {
            "event_code": match.group("chain"), "event_name": f"firewall {match.group('chain')}",
            "act": _verdict(match.group("prefix")), "smac": match.group("smac"), "proto": match.group("proto"),
            "rule": match.group("prefix").strip() or None,
        }
        for name in ("in_if", "out_if"):
            interface = match.group(name)
            if not interface.startswith("(unknown"):
                fields["deviceInboundInterface" if name == "in_if" else "deviceOutboundInterface"] = interface
        fields["src"], fields["spt"] = _endpoint(match.group("src"))
        fields["dst"], fields["dpt"] = _endpoint(match.group("dst"))
        nat = _MIKROTIK_NAT_RE.match(text, match.end())
        if nat and nat.group("b"):
            fields["sourceTranslatedAddress"], fields["sourceTranslatedPort"] = _endpoint(nat.group("b"))
        elif nat:
            fields["destinationTranslatedAddress"], fields["destinationTranslatedPort"] = _endpoint(nat.group("c"))
        return fields
    match = _MIKROTIK_LOGIN_RE.match(msg)
    if match:
        failed = match.group("failed") is not None
        return {
            "event_code": "login.failure" if failed else "login", "event_name": "login failure" if failed else "user session",
            "duser": match.group("failed_user" if failed else "user"), "src": match.group("failed_src" if failed else "src"),
            "app_name": match.group("failed_app" if failed else "app"), "act": "denied" if failed else "permitted",
        }
    return None


# -- Cisco Meraki, by the parser of that name -----------------------------------

_MERAKI_VERDICT_RE = re.compile(r"(allow|deny)\s|.{0,1000}?\spattern: (allow|deny)\s", re.DOTALL)
_MERAKI_REQUEST_RE = re.compile(r"(?:^|\s)request: (?P<method>[A-Z]{1,16}) (?P<url>\S+)\s*$")
_MERAKI_MESSAGE_RE = re.compile(r"\smessage: (?P<name>.{1,512})$", re.DOTALL)
_MERAKI_BLOCKED_RE = re.compile(
    r"(?P<name>Blocked (?:ARP|RA|DHCP) Packet) from (?P<smac>[0-9A-Fa-f:-]{17}) (?:with IP |\((?=[^\s()]{2,45}\)))(?P<src>[0-9A-Fa-f:.]{2,45})(?:[\s)]|$)"
)


def _read_meraki(app: Optional[str], msg: str) -> Optional[Fields]:
    pairs = _pairs(msg)
    kind = app or "event"
    detail = pairs.get("type") if kind == "events" else None
    fields: Fields = {
        "event_code": f"{kind}.{detail}" if detail else kind, "event_name": f"{kind} {detail}" if detail else kind,
        "proto": pairs.get("protocol", "").partition("/")[0], "smac": _mac(pairs.get("mac") or pairs.get("client_mac")), "threat": pairs.get("signature"),
        "suser": pairs.get("identity"),
    }
    for side, port, address in (("src", "spt", "sport"), ("dst", "dpt", "dport")):
        fields[side], fields[port] = _endpoint(pairs.get(side, ""))
        fields[port] = fields[port] or pairs.get(address)
    if fields["src"] is None:
        # Wireless events name the client in other ways.
        fields["src"] = _endpoint(pairs.get("ip_src") or pairs.get("client_ip") or "")[0]
        blocked = _MERAKI_BLOCKED_RE.match(msg)
        if blocked:
            fields.update(event_name=blocked.group("name"), act="denied", src=blocked.group("src"), smac=_mac(blocked.group("smac")))
    verdict = _MERAKI_VERDICT_RE.match(msg)
    if verdict:
        fields["act"] = "denied" if "deny" in verdict.groups() else "permitted"
    elif pairs.get("decision"):
        fields["act"] = _verdict(pairs["decision"])
    request = _MERAKI_REQUEST_RE.search(msg) if kind == "urls" else None
    if request:
        fields["request"] = request.group("url")
        fields["requestMethod"] = request.group("method") if request.group("method") != "UNKNOWN" else None
    message = _MERAKI_MESSAGE_RE.search(msg) if fields["threat"] else None
    if message:
        fields["event_name"] = message.group("name")
    return fields


# -- WatchGuard Firebox -----------------------------------------------------------

# Before it: "FVE6035FD3AE3 (2024-05-10T09:49:05) firewall: ".
_WATCHGUARD_RE = re.compile(r'(?:[0-9A-Z]{8,20} )?(?:\(?[\dT:.-]{5,32}\) )?(?:[\w-]{1,32}(?:\[\d{1,10}\])?: )?msg_id="(?P<code>[0-9A-F]{4}-[0-9A-F]{4})"\s?', re.DOTALL)
# A member of a cluster adds its name: "FIREBOX-1 Member2 (...) firewall[10]: ".
# With a program before them such words may be part of a sentence.
_WATCHGUARD_MEMBER_RE = re.compile(
    r'(?:[\w.-]{1,64} ){1,2}(?:\([\dT:.-]{10,32}\) )?[\w-]{1,32}(?:\[\d{1,10}\])?: msg_id="(?P<code>[0-9A-F]{4}-[0-9A-F]{4})"\s?'
)
_WATCHGUARD_SERIAL_RE = re.compile(r"[0-9A-Z]{8,20}")
_WATCHGUARD_TRAFFIC_RE = re.compile(
    r"(?:fqdn_(?:src|dst)_match=\"[^\"]{0,256}\" ){0,2}(?P<act>Allow|Deny|Drop) (?P<source_zone>\S{1,64}) (?P<destination_zone>\S{1,64}) (?:\d{1,5} )?(?P<proto>[a-z][\w-]{1,15}|\d{1,3}) "
    r"(?:\d{1,3} \d{1,3} )?(?P<src>[0-9A-Fa-f:.]{2,45}) (?P<dst>[0-9A-Fa-f:.]{2,45})(?: (?P<spt>\d{1,5}) (?P<dpt>\d{1,5}))?(?:\s|$)"
)
_WATCHGUARD_ATTACK_RE = re.compile(
    r"(?P<threat>(?:IPv[46] )?[A-Za-z][\w -]{2,48}?) (?:against (?P<dst>[0-9A-Fa-f:.]{2,45}) )?from (?:client )?(?P<src>[0-9A-Fa-f:.]{2,45}) detected\."
)
_WATCHGUARD_ENDS_RE = re.compile(
    r"Source IP(?: Address)?: (?P<src>[0-9A-Fa-f:.]{2,45})(?: Source Port: (?P<spt>\d{1,5}))? Destination IP(?: Address)?: (?P<dst>[0-9A-Fa-f:.]{2,45})(?: Destination Port: (?P<dpt>\d{1,5}))?(?:\s|$)"
)
_WATCHGUARD_FROM_RE = re.compile(
    r"(?:(?:(?:Blocked \w{4,8}|IP spoofing): )?Traffic detected|[\w -]{3,64} (?:negotiation|exchange)) from (?P<src>[0-9A-Fa-f:.]{2,45}) to (?P<dst>[0-9A-Fa-f:.]{2,45})(?: on port (?P<dpt>\d{1,5}))?[.\s]"
)
_WATCHGUARD_GATEWAYS_RE = re.compile(r" as (?P<role>initiator|responder) .{0,300}? local-?gw:(?P<local>\S{2,51}) remote-?gw:(?P<remote>\S{2,51})(?:\s|$)", re.DOTALL)
_WATCHGUARD_ARP_RE = re.compile(r"(?P<threat>ARP spoofing) attack detected, ip=(?P<src>[\d.]{7,15}), mac=(?P<smac>[0-9A-Fa-f:]{17})(?:,|$)")
_WATCHGUARD_BLOCKED_RE = re.compile(r"Temporarily blocking host (?P<src>[0-9A-Fa-f:.]{2,45})(?:\s|$)")
# The user name is what somebody typed, so a message that states two addresses
# this way is not read.
_WATCHGUARD_USER_RE = re.compile(
    r"(?:SSL VPN user|Mobile VPN with [\w-]{2,8} user|Management user|WSM User|Authentication of [A-Za-z ]{3,32}(?:user|client)) \[?(?P<suser>[^\s\[\]]{1,256})\]? "
    r"(?:from (?P<src>[0-9A-Fa-f:.]{2,45}) )?(?:(?P<yes>logged in|was accepted)|(?P<no>log in attempt was rejected|was rejected)|logged out|modified)(?=[\s.,]|$)"
)
# Messages that state a user and nothing else.
_WATCHGUARD_NAME_RE = re.compile(
    r"(?:User (?P<quota>[^\s'\[\]]{1,256}) used \d|(?:MUVPN|Mobile VPN with [\w-]{2,8}) user '?(?P<vpn>[^\s'\[\]]{1,256})'? (?:is authenticated|logged off)"
    r"|Updated Mobile VPN with [\w-]{2,8} session for user '(?P<updated>[^\s'\[\]]{1,256})',|(?P<admin>[^\s'\[\]]{1,256}) (?:added|removed) feature key "
    r"|Authentication of (?:firewall )?user \[(?P<failed>[^\s'\[\]]{1,256})\] failed\.|VPN \(\w{2,8}\) connection by user (?P<tdr>[^\s'\[\]]{1,256}) (?:failed to meet|met) "
    r"|Mobile device [0-9a-f-]{36}: (?:session for )?user (?P<device>[^\s'\[\]]{1,256}) (?:has|is) "
    r"|Virtual IP address from '[^\s']{1,64}' address pool is not available for Mobile VPN with [\w-]{2,8} user '(?P<pool>[^\s'\[\]]{1,256})'$)"
)
_WATCHGUARD_ADDRESS_RE = re.compile(r" (?:from|Real IP address is) [0-9A-Fa-f:.]{2,45}(?=\s|$)")
_WATCHGUARD_REAL_IP_RE = re.compile(r" Real IP address is (?P<src>[0-9A-Fa-f:.]{2,45}?)\.?\s*$")
_WATCHGUARD_POLICY_RE = re.compile(r"\((?P<rule>[^()]{1,128})\)\s*$")


def _read_watchguard(app: Optional[str], msg: str) -> Optional[Fields]:
    start = _WATCHGUARD_RE.match(msg) or (_WATCHGUARD_MEMBER_RE.match(msg) if app is None else None)
    if start is not None and msg[:1] == "(" and app is not None and not _WATCHGUARD_SERIAL_RE.fullmatch(app):
        return None  # a value in brackets that another program logged
    if start is None:
        return None
    fields: Fields = {"event_code": start.group("code"), "event_name": msg[start.end():start.end() + 200].strip() or "event"}
    match = _WATCHGUARD_TRAFFIC_RE.match(msg, start.end())
    if match:
        fields.update(match.groupdict())
        fields["event_name"] = f"traffic {match.group('act')}"
        fields["act"] = "permitted" if match.group("act") == "Allow" else "denied"
        pairs = _pairs(msg[match.end():])
        fields["suser"] = pairs.get("src_user")
        # The login of a mail or file transfer session.
        fields["duser"] = pairs.get("user")
        fields["out"], fields["in"] = pairs.get("sent_bytes"), pairs.get("rcvd_bytes")
        if pairs.get("dstname"):
            fields["request"] = pairs["dstname"] + pairs.get("arg", "")
        policy = _WATCHGUARD_POLICY_RE.search(msg[-200:])
        if policy:
            fields["rule"] = policy.group("rule")
        return fields
    match = _WATCHGUARD_ATTACK_RE.match(msg, start.end()) or _WATCHGUARD_ARP_RE.match(msg, start.end())
    if match:
        fields.update(match.groupdict())
        fields["event_name"] = fields["threat"]
    else:
        ends = _WATCHGUARD_ENDS_RE.findall(msg, start.end())
        found = _WATCHGUARD_FROM_RE.match(msg, start.end())
        if found:
            fields["src"], fields["spt"] = _endpoint(found.group("src"))
            fields["dst"], fields["dpt"] = _endpoint(found.group("dst").rstrip("."))
            fields["dpt"] = fields["dpt"] or found.group("dpt")
        elif len(ends) == 1:
            fields.update(zip(("src", "spt", "dst", "dpt"), ends[0]))
        else:
            _read_watchguard_vpn(msg[start.end():], fields)
    return fields


def _read_watchguard_vpn(text: str, fields: Fields) -> None:
    user = _WATCHGUARD_USER_RE.match(text)
    if user:
        addresses = len(_WATCHGUARD_ADDRESS_RE.findall(text))
        if addresses > 1:
            # The name itself holds an address: nothing here can be trusted.
            return
        fields["suser"] = user.group("suser")
        fields["act"] = "permitted" if user.group("yes") else "denied" if user.group("no") else None
        address = user if user.group("src") else _WATCHGUARD_REAL_IP_RE.search(text)
        if address and addresses == 1:
            fields["src"] = address.group("src")
        return
    named = _WATCHGUARD_NAME_RE.match(text)
    if named:
        fields["suser"] = named.group(str(named.lastgroup))
        fields["act"] = "denied" if named.lastgroup == "failed" else None
        return
    blocked = _WATCHGUARD_BLOCKED_RE.match(text)
    if blocked:
        fields["src"] = blocked.group("src")
        return
    gateways = _WATCHGUARD_GATEWAYS_RE.search(text)
    if gateways:
        ends = [_endpoint(gateways.group("local")), _endpoint(gateways.group("remote"))]
        if gateways.group("role") == "responder":
            ends.reverse()
        (fields["src"], fields["spt"]), (fields["dst"], fields["dpt"]) = ends


# -- Symantec Endpoint Protection Manager ------------------------------------------

_SEP_KEYS = {key: name for name, keys in _DEVICES["symantec_ep"].items() for key in keys}
_SEP_KEY_RE = re.compile(rf",\s?({'|'.join(sorted(map(re.escape, _SEP_KEYS), key=len, reverse=True))}): ?")
# Sources that say no more than "this computer".
_SEP_ITSELF = frozenset({"0.0.0.0", "::", "127.0.0.1", "::1"})
_SEP_FLOW_RE = re.compile(r",(?:(TCP|UDP|ICMP|IP|ETHERNET|OTHERS),)?(Inbound|Outbound)(?:,(TCP|UDP|ICMP|IP|ETHERNET|OTHERS))?,")


# The same text without its syslog tag: the computer, then a list of names, or
# what application control did.
_SEP_BARE_RE = re.compile(r"(?:(?:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,)?[A-Z][a-z]{1,15},)?[\w.-]{1,255},(?:Event Description: |Local Host(?: IP)?: )"
    r"|(?:Virus|Security risk|Potential risk) found,(?:Computer name|IP Address): ")
# Where a threat came from, always in this order. A file path may hold it too.
_SEP_ORIGIN_RE = re.compile(r",User: [^,]*,Source computer: (?P<name>[^,]{0,255}),Source IP: (?P<src>[^,\s]{2,45})(?=,|$)")
_SEP_CONTROL_RE = re.compile(r"[\w.-]{1,255},(?P<src>\d{1,3}(?:\.\d{1,3}){3}),(?P<act>Blocked|Allowed|Continue|Terminated),(?P<name>[^,]{0,512}),.{0,512}?,?Begin: \d{4}-", re.DOTALL)


def _read_sep(app: Optional[str], msg: str) -> Optional[Fields]:
    if app != "SymantecServer" and (app is not None or not _SEP_BARE_RE.match(msg)):
        control = _SEP_CONTROL_RE.match(msg) if app is None else None
        if control is None:
            return None
        return {"event_code": "sep.control", "event_name": control.group("name") or "application control", "src": control.group("src"),
                "act": _verdict(control.group("act")) or control.group("act")}
    values: Dict[str, str] = {}
    repeated = set()
    keys = list(_SEP_KEY_RE.finditer(msg))
    for match in keys:
        name = _SEP_KEYS[match.group(1)]
        if name in values:
            repeated.add(name)
        # A value ends at the next comma, except free text.
        end = msg.find(",", match.end())
        values[name] = msg[match.end():end if end != -1 else len(msg)].strip()
    for name in repeated:
        del values[name]
    fields: Fields = {
        "event_code": "sep", "event_name": values.get("description") or values.get("threat") or "Symantec Endpoint Protection event",
        "suser": values.get("user"), "rule": values.get("rule"), "threat": values.get("threat"),
        "fname": values.get("application"), "act": _verdict(values.get("action", "")) or values.get("action"),
    }
    local = {"src": values.get("local") or values.get("address"), "spt": values.get("local_port"),
             "smac": _mac(values.get("local_mac")), "shost": values.get("local_name")}
    remote = {"src": values.get("remote"), "spt": values.get("remote_port"),
              "smac": _mac(values.get("remote_mac")), "shost": values.get("remote_name")}
    flows = _SEP_FLOW_RE.findall(msg)
    inbound = False
    if len(flows) == 1:
        inbound = flows[0][1] == "Inbound"
        proto = flows[0][0] or flows[0][2]
        fields["proto"] = proto if proto in ("TCP", "UDP", "ICMP") else None
        fields["deviceDirection"] = "0" if inbound else "1"
        fields["event_code"] = "sep.traffic"
        if fields["event_name"].startswith("Symantec"):
            fields["event_name"] = f"traffic {values.get('action') or flows[0][1]}"
    source, target = (remote, local) if inbound else (local, remote)
    fields.update(source)
    if len(flows) == 1 or values.get("remote"):
        fields.update({"dst": target["src"], "dpt": target["spt"], "dmac": target["smac"], "dhost": target["shost"]})
    origins = _SEP_ORIGIN_RE.findall(msg) if msg.count(",Source IP:") == msg.count(",User: ") == 1 else []
    if origins and not fields.get("dst") and is_ip(origins[0][1]) and origins[0][1] not in _SEP_ITSELF:
        name, address = origins[0]
        fields.update({"src": address, "shost": name.strip(), "smac": None, "dst": local["src"], "dhost": local["shost"]})
    if fields.get("proto") is None:
        # Without a transport the "ports" are types and codes.
        fields.pop("spt", None)
        fields.pop("dpt", None)
    return fields


# -- Cisco ISE ----------------------------------------------------------------------

_ISE_RE = re.compile(
    r"(?:(?P<category>CISE_\w{1,64}):? )?(?:\d{10} \d{1,3} \d{1,3} )?(?:\d{4}-\d\d-\d\d )?[\d:.]{5,16} [+-]\d\d:?\d\d \d{10} "
    r"(?P<code>\d{5}|\d{4}) (?P<level>[A-Z]{4,8})\s+(?P<name>[^,]{1,256})"
)
# A long message comes in parts; only the first says what happened.
_ISE_PART_RE = re.compile(r"(?:(?P<category>CISE_\w{1,64}):? )?\d{10} \d{1,3} [1-9]\d{0,2} (?=[A-Za-z][\w -]{0,63}=)")
_ISE_LOGIN_RE = re.compile(r"(?P<result>Accepted|Failed) \S{1,32} for (?:invalid user )?(?P<suser>\S{1,256}) from (?P<src>[0-9A-Fa-f:.]{2,45}) port (?P<spt>\d{1,5}) ssh2$")
_ISE_PAIR_RE = re.compile(r",\s*(?P<key>[A-Za-z][\w -]{0,63})=(?P<value>(?:\\.|[^,\\])*)")


def _read_ise(app: Optional[str], msg: str) -> Optional[Fields]:
    match = _ISE_RE.match(msg) or _ISE_PART_RE.match(msg)
    category = (match and match.group("category")) or app or ""
    if match is None or not category.startswith("CISE_"):
        return None
    pairs: Dict[str, str] = {}
    part = match.re is _ISE_PART_RE
    for pair in _ISE_PAIR_RE.finditer(f",{msg[match.end():]}" if part else msg, 0 if part else match.end()):
        pairs.setdefault(pair.group("key"), pair.group("value").strip())
    station = pairs.get("Calling-Station-ID", "")
    # The first name that holds an address, not the first with a value: a
    # station is often a MAC address.
    names = _DEVICES["cisco_ise"]
    fields = pick({key: value for key, value in pairs.items() if key not in names["src"] or is_ip(value)}, names)
    fields.update({
        "event_code": "part" if part else match.group("code"), "event_name": category if part else match.group("name"), "cat": category,
        "act": "permitted" if "Passed" in category else "denied" if "Failed" in category else None, "smac": _mac(station),
    })
    login = _ISE_LOGIN_RE.match(pairs.get("OperationMessageText", ""))
    if login and "src" not in fields:
        fields.update(src=login.group("src"), spt=login.group("spt"), suser=login.group("suser"))
        fields["act"] = "permitted" if login.group("result") == "Accepted" else "denied"
    return fields


# -- Citrix NetScaler (ADC), by the parser of that name -----------------------------

_NETSCALER_RE = re.compile(r"(?:[\w-]{1,32} : )?(?:(?P<partition>[a-z]\w{0,63}) )?(?:(?P<module>[A-Z][A-Z0-9_]{1,31}) )?(?P<event>[A-Za-z]\w{1,63}) \d{1,20}(?: \d{1,10})? :\s+")
_NETSCALER_TAGS_RE = re.compile(r"(?:\[[^\[\]]{0,128}\]){1,16} ")
# Values run up to " - "; a quoted one may hold anything.
_NETSCALER_PART_RE = re.compile(r"(?P<key>[A-Za-z][A-Za-z_]{1,31}(?: ?ip)?):? (?P<value>\"[^\"]*\"|.*)", re.DOTALL)


# The application firewall: "192.0.2.1 1000002-PPE1 - profile ...".
_NETSCALER_APPFW_RE = re.compile(r"(?P<src>[0-9A-Fa-f:.]{2,45}) \d{1,20}-PPE\d{1,3} - ")


def _read_netscaler(app: Optional[str], msg: str) -> Optional[Fields]:
    match = _NETSCALER_RE.match(msg)
    if match is None:
        return None
    module, event = match.group("module"), match.group("event")
    fields: Fields = {"event_code": ".".join(filter(None, (module, event))), "event_name": " ".join(filter(None, (module, event)))}
    parts: Dict[str, str] = {}
    for text in _NETSCALER_TAGS_RE.sub("", msg[match.end():]).split(" - "):
        part = _NETSCALER_PART_RE.match(text.strip())
        if part:
            parts.setdefault(part.group("key").lower(), part.group("value").strip().strip('"'))
    for key, side, port in (("source", "src", "spt"), ("client_ip", "src", "spt"), ("clientip", "src", "spt"), ("remote_ip", "src", "spt"), ("source_ip", "src", "spt"), ("nsica_session_client_ip", "src", "spt"),
                            ("destination", "dst", "dpt"), ("vserver", "dst", "dpt"), ("destination_ip", "dst", "dpt"), ("serverip", "dst", "dpt"), ("server_ip", "dst", "dpt"), ("nsica_session_server_ip", "dst", "dpt")):
        address, number = _endpoint(parts.get(key, "").split(" ")[0])
        if address and not fields.get(side):
            fields[side], fields[port] = address, number
    for port, names in (("spt", ("clientport", "source_port", "nsica_session_client_port")), ("dpt", ("serverport", "server_port", "destination_port", "nsica_session_server_port"))):
        fields[port] = fields.get(port) or next((parts[name] for name in names if parts.get(name)), None)
    if module == "APPFW" and not fields.get("src"):
        client = _NETSCALER_APPFW_RE.match(msg, match.end())
        if client:
            fields["src"] = client.group("src")
            fields["act"] = "denied" if msg.rstrip().endswith("<blocked>") else None
    user, at, address = parts.get("context", "").rpartition("@")
    if at:
        fields["duser"] = user
        fields["src"] = fields.get("src") or address
    fields["duser"] = fields.get("duser") or parts.get("user")
    fields["in"], fields["out"] = parts.get("total_bytes_recv"), parts.get("total_bytes_send")
    if event in ("LOGIN", "LOGIN_FAILED"):
        fields["act"] = "permitted" if event == "LOGIN" else "denied"
    return fields


def read(hint: str, app: Optional[str], msg: str, raw: str) -> Optional[Tuple[str, Fields]]:
    """Return ``(bundled mapping name, fields)``, or ``None`` for other messages."""
    event = read_windows(msg, raw)
    if event is not None:
        return "windows", event
    if hint == "meraki":
        return "meraki", _read_meraki(app, msg) or {}
    if hint == "netscaler" or (hint == "record" and msg.startswith("default ")):
        fields = _read_netscaler(app, msg)
        return None if fields is None else ("netscaler", fields)
    for vendor, marker, reader in _READERS:
        if marker in msg or app == marker:
            fields = reader(app, msg)
            if fields is not None:
                return vendor, fields
    return None


# A text every message of the device holds, to skip the others cheaply.
_READERS: Tuple[Tuple[str, str, Callable[[Optional[str], str], Optional[Fields]]], ...] = (
    ("sonicwall", "sn=", _read_sonicwall),
    ("mikrotik", " out:", _read_mikrotik),
    ("mikrotik", " via ", _read_mikrotik),
    ("watchguard", "msg_id=", _read_watchguard),
    ("symantec_ep", "SymantecServer", _read_sep),
    ("symantec_ep", "Remote Host IP: ", _read_sep),
    ("symantec_ep", "Begin: ", _read_sep),
    ("symantec_ep", " found,", _read_sep),
    ("cisco_ise", ", ", _read_ise),
)

__all__: List[str] = ["read"]
