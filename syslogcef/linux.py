"""Fields from the text of common Linux security messages.

Covers sshd, sudo, su, PAM and the netfilter log (iptables, nftables, ufw).
:func:`extract_fields` returns values under CEF key names, or an empty dict
for any other message.

Much of this text is chosen by whoever talks to the host: a login name may
read ``x from 192.0.2.1 port 22 ssh2``. A name is therefore matched up to
the *last* place where the fixed text that follows it fits, an address or
port is reported only when it is a valid one, and patterns are anchored at
the start of the message without nested quantifiers.
"""

from __future__ import annotations

import re
from typing import Dict, Mapping, Optional

from .utils import is_ip
from .validation import CEF_KEYS, value_problem

_NAME = r".{0,1000}"
_ADDR = r"(?P<src>[0-9A-Fa-f:.]{2,64}(?:%[\w.-]{1,32})?)"
_PORT = r"port (?P<spt>\d{1,5})"
_KIND = r"(?:(?:invalid|authenticating|illegal) user |user )"

_SSHD = tuple(
    re.compile(source, re.DOTALL)
    for source in (
        r"(?P<act>Accepted|Failed|Partial|Postponed) \S{1,64} for (?:(?:invalid|illegal) user )?"
        rf"(?P<duser>{_NAME}) from {_ADDR} {_PORT}(?: ssh2)?(?: \[preauth\]|: .*)?$",
        rf"(?:Invalid|Illegal) user (?P<duser>{_NAME}) from {_ADDR}(?: {_PORT})?$",
        r"(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?"
        rf"(?P<duser>{_NAME}) from {_ADDR} {_PORT}(?: ssh2)?(?: \[preauth\])?$",
        rf"User (?P<duser>{_NAME}) from {_ADDR} (?P<act>not allowed) because ",
        rf"(?:Connection (?:closed|reset) by|Disconnected from) {_KIND}(?P<duser>{_NAME}) {_ADDR} {_PORT}(?: \[preauth\])?$",
        rf"Disconnecting {_KIND}(?P<duser>{_NAME}) {_ADDR} {_PORT}: Too many authentication failures(?: \[preauth\])?$",
        rf"(?:Connection (?:closed|reset) by|Disconnected from|Received disconnect from|Connection from"
        rf"|Did not receive identification string from|Unable to negotiate with"
        rf"|(?:error: )?(?:kex_exchange_identification|banner exchange): Connection from) {_ADDR} {_PORT}(?!\d)",
    )
)
_SUDO = re.compile(
    r"\s*(?P<suser>\S{1,256}) : (?:(?P<problem>[^;=]{1,200}) ; )?"
    r"(?:(?:HOST|TTY|CHROOT|PWD|CWD)=[^;]{0,4096} ; ){1,5}USER=(?P<duser>[^;]{1,256}) ; "
    r"(?:(?:GROUP|TSID|ENV)=[^;]{0,4096} ; ){0,3}COMMAND=(?P<command>.*)$",
    re.DOTALL,
)
_SU = re.compile(r"(?P<failed>FAILED SU )?\(to (?P<duser>[^)]{1,256})\) (?P<suser>\S{1,256}) on ")
_PAM_FAILURE = re.compile(
    r"pam_\w{1,32}\([^)]{1,128}\): authentication failure; logname=\S* uid=\d* euid=\d* tty=\S* "
    rf"ruser=(?P<suser>\S*) rhost=(?P<src>\S*)(?:\s+user=(?P<duser>{_NAME}))?$",
    re.DOTALL,
)
_PAM_SESSION = re.compile(
    r"pam_\w{1,32}\([^)]{1,128}\): session (?:opened|closed) for user (?P<duser>[^\s(]{1,256})(?:\(uid=\d+\))?"
    r"(?: by (?P<suser>[^\s(]{0,256})\(uid=\d+\))?\s*$"
)

# The kernel writes these in this order. An ICMP error quotes the packet
# that caused it in brackets after its own fields, so the first of each is
# the one that belongs to the logged packet.
_NETFILTER = re.compile(
    r"(?P<prefix>.{0,200}?)(?<!\S)IN=(?P<in_if>\S{0,64}) OUT=(?P<out_if>\S{0,64}) .{0,400}?"
    r"(?<!\S)SRC=(?P<src>\S{2,64}) DST=(?P<dst>\S{2,64}) ",
    re.DOTALL,
)
_NETFILTER_PROTO = re.compile(r"(?<!\S)PROTO=(?P<proto>\S{1,31})(?: SPT=(?P<spt>\d{1,5}) DPT=(?P<dpt>\d{1,5}))?(?!\S)")
_VERDICT = re.compile(r"(?<![A-Za-z])(?:(?P<deny>BLOCK|DROP|REJECT|DENY|DENIED)|(?P<allow>ALLOW|ACCEPT))(?:ED|PED)?(?![A-Za-z])", re.IGNORECASE)

_SSHD_ACTIONS = {"Accepted": "permitted", "Failed": "denied", "not allowed": "denied"}

# Programs whose messages quote names chosen by a remote or local user.
_AUTH_PROGRAMS = frozenset({"sshd", "sshd-session", "sshd-auth", "sudo", "su"})

# Every field reported here, as "linux.<name>" to mapping templates.
FIELD_NAMES = (
    "src", "spt", "dst", "dpt", "proto", "act", "suser", "duser",
    "deviceInboundInterface", "deviceOutboundInterface", "command",
)

# Fields a key=value message from any other program may state.
_PAIR_KEYS = ("src", "spt", "dst", "dpt", "proto", "act", "suser", "duser")


def _valid(fields: Mapping[str, Optional[str]]) -> Dict[str, str]:
    """Keep the values that fit their CEF key; src and dst may be IPv6."""
    kept: Dict[str, str] = {}
    for key, value in fields.items():
        if not value:
            continue
        if key in ("src", "dst"):
            if not is_ip(value):
                continue
        elif key in CEF_KEYS and value_problem(key, value) is not None:
            continue
        kept[key] = value
    return kept


def _from_program(program: str, msg: str) -> Dict[str, Optional[str]]:
    if program.startswith("sshd"):
        for pattern in _SSHD:
            match = pattern.match(msg)
            if match:
                found = match.groupdict()
                found["act"] = _SSHD_ACTIONS.get(found.get("act") or "")
                return found
    elif program == "sudo":
        match = _SUDO.match(msg)
        if match:
            found = match.groupdict()
            found["act"] = "denied" if found.pop("problem") else "permitted"
            if msg.count(" ; USER=") > 1:
                # A directory or command named "x ; USER=y": which one sudo
                # wrote cannot be told.
                del found["duser"]
            return found
    elif program == "su":
        match = _SU.match(msg)
        if match:
            return {
                "suser": match.group("suser"),
                "duser": match.group("duser"),
                "act": "denied" if match.group("failed") else "permitted",
            }
    return {}


def _from_pam(msg: str) -> Dict[str, Optional[str]]:
    match = _PAM_FAILURE.match(msg)
    if match:
        return {**match.groupdict(), "act": "denied"}
    match = _PAM_SESSION.match(msg)
    return match.groupdict() if match else {}


def _from_netfilter(msg: str) -> Dict[str, Optional[str]]:
    match = _NETFILTER.match(msg)
    if not match:
        return {}
    found = {
        "src": match.group("src"),
        "dst": match.group("dst"),
        "deviceInboundInterface": match.group("in_if"),
        "deviceOutboundInterface": match.group("out_if"),
    }
    transport = _NETFILTER_PROTO.search(msg, match.end())
    if transport:
        found.update(transport.groupdict())
    verdict = _VERDICT.search(match.group("prefix"))
    if verdict:
        found["act"] = "denied" if verdict.group("deny") else "permitted"
    return found


def extract_fields(app: Optional[str], msg: str) -> Dict[str, str]:
    """Return the CEF fields stated in *msg*, logged by the program *app*."""
    if msg.startswith("pam_"):
        return _valid(_from_pam(msg))
    if app in _AUTH_PROGRAMS:
        return _valid(_from_program(app, msg))
    if "SRC=" in msg:
        return _valid(_from_netfilter(msg))
    return {}


def fields_from_pairs(app: Optional[str], msg: str, kv: Mapping[str, str]) -> Dict[str, str]:
    """Return the usable network and user fields among the pairs of a message.

    Programs that log names chosen by a user give none: ``src=192.0.2.1``
    in such a message may be part of a login name.
    """
    if app in _AUTH_PROGRAMS or msg.startswith("pam_"):
        return {}
    return _valid({key: kv.get(key) for key in _PAIR_KEYS})


__all__ = ["FIELD_NAMES", "extract_fields", "fields_from_pairs"]
