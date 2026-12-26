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

from .services import is_access_log, read as read_service
from .utils import split_endpoint
from .validation import valid_fields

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
        # Older releases leave the port out.
        rf"(?:error: )?(?:Received disconnect from|Did not receive identification string from|Connection closed by) {_ADDR}(?:: |$| \[preauth\]$)",
        rf"reverse mapping checking getaddrinfo for \S{{1,255}} \[{_ADDR}\] failed",
        rf"Address {_ADDR} maps to \S{{1,255}}, but this does not map back",
        rf"error: PAM: (?P<act>.{{1,64}}?) for (?:illegal user |invalid user )?(?P<duser>{_NAME}) from {_ADDR}(?: via \S{{1,255}})?(?: \[preauth\])?$",
        rf"Bad protocol version identification '.{{0,1000}}' from {_ADDR}(?: {_PORT})?$",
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
    r"(?:(?:pam_\w{1,32}\([^)]{1,128}\): )?authentication failure|PAM \d{1,3} more authentication failures?); logname=\S* uid=\d* euid=\d* tty=\S* "
    rf"ruser=(?P<suser>\S*) rhost=(?P<src>\S*)(?:\s+user=(?P<duser>{_NAME}))?\s*$",
    re.DOTALL,
)
_PAM_SESSION = re.compile(
    r"pam_\w{1,32}\([^)]{1,128}\): session (?:opened|closed) for user (?P<duser>[^\s(]{1,256})(?:\(uid=\d+\))?"
    r"(?: by (?P<suser>[^\s(]{0,256})\(uid=\d+\))?\s*$"
)
# Verdicts about an account. The text behind the name ends the message, so what
# somebody typed as a name cannot stand for it.
_PAM_ACCOUNT = tuple(
    re.compile(rf"pam_\w{{1,32}}\([^)]{{1,128}}\): {{0,4}}{source}", re.DOTALL)
    for source in (
        r"(?:Access denied|received|Password change failed|Authentication failed|password check failed) for user \(?(?P<duser>[^()]{0,256}?)\)?(?:: \d{1,3} \([^()]{1,100}\))?$",
        rf"access denied for user [`'](?P<duser>{_NAME})' from [`'](?P<src>[^`']{{1,255}})'$",
        r"account {1,4}(?P<duser>\S{1,256}) {1,4}has {1,4}expired {1,4}\((?:account|failed to change password)[^()]{0,40}\)$",
        rf"User (?P<duser>{_NAME}) is temporarily locked out due to \d{{1,6}} consecutive failed login attempts$",
        rf"Consecutive login failures for user (?P<duser>{_NAME}) account temporarily locked$",
    )
)
# The tools that change accounts write names the system knows, in this wording.
_ACCOUNT_PROGRAMS = frozenset({"useradd", "usermod", "userdel", "gpasswd", "passwd", "chsh", "chfn", "chage"})
_ACCOUNT = tuple(
    re.compile(source)
    for source in (
        r"user (?P<duser>[^\s']{1,256}) (?:added|removed) by (?P<suser>[^\s']{1,256}) (?:to|from) group [^\s']{1,256}$",
        r"new user: name=(?P<duser>[^\s,']{1,256}), UID=\d{1,10}, ",
        r"password for '(?P<duser>[^']{1,256})' changed by '(?P<suser>[^']{1,256})'$",
        r"(?:failed adding user|delete user|changed? user|add|delete) '(?P<duser>[^']{1,256})'(?=,|$| (?:shell|information|to|from|password|UID|GID|home)\b)",
    )
)

# The kernel writes these in this order. An ICMP error quotes the packet
# that caused it in brackets after its own fields, so the first of each is
# the one that belongs to the logged packet.
_NETFILTER = re.compile(
    r"(?P<prefix>.{0,200}?)(?<![^\s\]])IN=(?P<in_if>\S{0,64}) OUT=(?P<out_if>\S{0,64}) .{0,400}?"
    r"(?<!\S)SRC=(?P<src>\S{2,64}) DST=(?P<dst>\S{2,64}) ",
    re.DOTALL,
)
_NETFILTER_PROTO = re.compile(r"(?<!\S)PROTO=(?P<proto>\S{1,31})(?: SPT=(?P<spt>\d{1,5}) DPT=(?P<dpt>\d{1,5}))?(?!\S)")
_VERDICT = re.compile(r"(?<![A-Za-z])(?:(?P<deny>BLOCK|DROP|REJECT|DENY|DENIED)|(?P<allow>ALLOW|ACCEPT))(?:ED|PED)?(?![A-Za-z])", re.IGNORECASE)

# EdgeOS and VyOS name the rule set, the rule and the verdict: "[WAN_IN-10-D]".
_UBIQUITI_RULE = re.compile(r"\[[\w-]{1,64}-(?:\d{1,10}|default)-([ADR])\]$")

_SSHD_ACTIONS = {"Accepted": "permitted", "Failed": "denied", "not allowed": "denied"}

# Programs whose messages quote names chosen by a remote or local user.
_AUTH_PROGRAMS = frozenset({"sshd", "sshd-session", "sshd-auth", "sudo", "su"})


def is_login_program(app: Optional[str]) -> bool:
    """Whether the messages of *app* hold names typed by whoever logs in.

    Such a name may be written to look like the message of a firewall, so
    these messages are never searched for another device.
    """
    return app in _AUTH_PROGRAMS

# What announces a name in a sentence: "user x", "for 'x", "login: x", but not "user=x".
_NAME_AHEAD_RE = re.compile(r"\b(?:for|user|username|login|logname|name|account)\b(?!\s?=)", re.IGNORECASE)

# Every field reported here, as "linux.<name>" to mapping templates.
FIELD_NAMES = (
    "src", "spt", "dst", "dpt", "proto", "act", "suser", "duser",
    "deviceInboundInterface", "deviceOutboundInterface", "command",
    "smac", "request", "requestMethod", "outcome", "destinationDnsDomain",
)

# What devices write for "no value".
_NOTHING = frozenset({"-", "?", "N/A", "n/a", "none", "None", "unknown", "(null)", "null", "*"})
_PROTO_RE = re.compile(r"(\d{1,3}|[A-Za-z][\w-]{0,15})(?:/[\w.-]*)?")

# Fields a key=value message from any other program may state.
_PAIR_KEYS = ("src", "spt", "dst", "dpt", "proto", "act", "suser", "duser")


def _from_program(program: str, msg: str) -> Dict[str, Optional[str]]:
    if program.startswith("sshd"):
        msg = msg.rstrip()
        for pattern in _SSHD:
            match = pattern.match(msg)
            if match:
                found = match.groupdict()
                act = found.get("act") or ""
                found["act"] = "denied" if msg.startswith("error: PAM: ") else _SSHD_ACTIONS.get(act)
                return found
        if msg.startswith("PAM "):
            return _from_pam(msg)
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
    if match:
        return match.groupdict()
    text = msg.rstrip()
    for pattern in _PAM_ACCOUNT:
        match = pattern.match(text)
        if match:
            return {**match.groupdict(), "act": "denied"}
    return {}


def _from_netfilter(app: Optional[str], msg: str) -> Dict[str, Optional[str]]:
    match = _NETFILTER.match(msg)
    if not match or (app not in (None, "kernel") and _NAME_AHEAD_RE.search(match.group("prefix"))):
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
    rule = _UBIQUITI_RULE.search(match.group("prefix")[-80:])
    if rule:
        found["act"] = "permitted" if rule.group(1) == "A" else "denied"
    elif verdict:
        found["act"] = "denied" if verdict.group("deny") else "permitted"
    return found


def extract_fields(app: Optional[str], msg: str, raw: str = "") -> Optional[Dict[str, str]]:
    """Return the CEF fields stated in *msg*, logged by the program *app*.

    ``None`` means that no rule here knows the message.
    """
    if msg.startswith("pam_") or (app or "").endswith("(pam_unix)"):
        return valid_fields(_from_pam(msg))
    if app in _AUTH_PROGRAMS:
        return valid_fields(_from_program(app, msg))
    if app in _ACCOUNT_PROGRAMS:
        for pattern in _ACCOUNT:
            match = pattern.match(msg)
            if match:
                return valid_fields(match.groupdict())
    if "SRC=" in msg and not is_access_log(msg):
        return valid_fields(_from_netfilter(app, msg))
    fields = read_service(app, msg, raw)
    if fields is None:
        return None
    return valid_fields({name: value for name, value in fields.items() if value not in _NOTHING})


_FIRST_PAIR_RE = re.compile(r"[\w-]=")


def _first_pair(msg: str) -> int:
    match = _FIRST_PAIR_RE.search(msg)
    return match.start() if match else 0


def fields_from_pairs(app: Optional[str], msg: str, kv: Mapping[str, str]) -> Dict[str, str]:
    """Return the usable network and user fields among the pairs of a message.

    Programs that log names chosen by a user give none: ``src=192.0.2.1``
    in such a message may be part of a login name. After a word that
    announces a name ("login failed for ...") only users are read.
    """
    if app in _AUTH_PROGRAMS or msg.startswith("pam_") or (app or "").endswith("(pam_unix)"):
        return {}
    fields = {key: kv[key] for key in _PAIR_KEYS if key in kv and kv[key] not in _NOTHING}
    if fields and (str(app).lower() in ("cron", "crond") or _NAME_AHEAD_RE.search(msg, 0, _first_pair(msg))):
        fields = {key: value for key, value in fields.items() if key in ("suser", "duser")}
    for key in ("suser", "duser"):
        # "[USER=root]" and "[... user=vpxuser] text".
        if fields.get(key, "").endswith("]") and "[" not in fields[key]:
            fields[key] = fields[key][:-1]
    if not fields:
        return {}
    for side, port in (("src", "spt"), ("dst", "dpt")):
        # Many programs write "src=192.0.2.1:80".
        if ":" in fields.get(side, ""):
            address, inner = split_endpoint(fields[side])
            if inner and address:
                fields[side] = address
                fields.setdefault(port, inner)
    if "proto" in fields:
        proto = _PROTO_RE.fullmatch(fields["proto"])
        fields["proto"] = proto.group(1) if proto else ""
    return valid_fields(fields)


__all__ = ["FIELD_NAMES", "extract_fields", "fields_from_pairs"]
