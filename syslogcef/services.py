"""Fields from the messages of common network services.

Web servers and proxies, name and DHCP servers, mail and file servers, VPN
gateways, the Linux audit log, and programs that log JSON. As in
:mod:`syslogcef.linux`, much of this text is chosen by whoever talks to the
service: patterns are anchored, and where a second address could have been
written into the message by a client, none is reported.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, Callable, Dict, List, Optional, Tuple

from .cisco import from_ftd_event
from .fields import load_fields
from .utils import is_ip, load_json

Fields = Dict[str, Optional[str]]

_IP = r"[0-9A-Fa-f:.]{2,45}"
_IPV4 = r"\d{1,3}(?:\.\d{1,3}){3}"


def _plain(address: Optional[str]) -> Optional[str]:
    """Undo ``::ffff:192.0.2.1``, how a dual-stack socket shows IPv4."""
    if address and address.lower().startswith("::ffff:") and "." in address:
        return address[7:]
    return address


def split_endpoint(text: str) -> Tuple[Optional[str], Optional[str]]:
    """Split ``192.0.2.1:80``, ``[2001:db8::1]:80``, ``2001:db8::1#80`` or an address alone."""
    text = text.strip()
    if is_ip(text.strip("[]")):
        return _plain(text.strip("[]")), None
    host, _, port = text.rpartition("#" if "#" in text else ":")
    host = host.strip("[]")
    return (_plain(host), port) if port.isdigit() and is_ip(host) else (None, None)


# -- Web servers and proxies --------------------------------------------------------

# host ident user [time] "request" status, optionally behind the virtual host
# or a "thread |" column. The client writes only what follows the first quote,
# except its login name, which the time must follow.
_ACCESS_COLUMN_RE = re.compile(r"[^\"\[\]|]{0,120}\| ?")
_ACCESS_RE = re.compile(
    rf"(?:[^\s\"\[\]]{{0,255}}[A-Za-z][^\s\"\[\]]{{0,255}} )?(?P<src>{_IP}) "
    rf"(?:(?P<behind>{_IP}) )?\S{{1,64}} (?P<suser>(?:[^\"\\]|\\.){{1,8192}}) \[\d\d/[A-Z][a-z]{{2}}/\d{{4}}[: ][^\]]{{8,24}}\] "
    r"\"(?:(?P<requestMethod>[A-Z]{3,16}) (?P<request>[^\s\"]{1,16384})(?: HTTP/[\d.]{1,4})?|(?:[^\"\\]|\\.){0,16384})\" (?:(?P<outcome>\d{3})(?!\d)|- )"
)
_NGINX_ERROR_RE = re.compile(r"(?:\d{4}/\d\d/\d\d \d\d:\d\d:\d\d )?\[(?:debug|info|notice|warn|error|crit|alert|emerg)\] \d{1,10}#\d{1,10}: ")
_NGINX_CLIENT_RE = re.compile(rf", client: (?P<src>{_IP})(?=,|$)")
_NGINX_REQUEST_RE = re.compile(r", request: \"(?P<requestMethod>[A-Z]{3,16}) (?P<request>[^\s\"]{1,4096})")
_HAPROXY_RE = re.compile(rf"(?:haproxy\[\d{{1,10}}\]: )?(?P<src>{_IP}):(?P<spt>\d{{1,5}}) \[\d\d/[A-Z][a-z]{{2}}/\d{{4}}:[\d:.]{{8,16}}\] ")
_HAPROXY_CONNECT_RE = re.compile(rf"Connect from (?P<src>{_IP}):(?P<spt>\d{{1,5}}) to (?P<dst>{_IP}):(?P<dpt>\d{{1,5}}) \([^()\s]{{1,255}}/(?:HTTP|TCP)\)$")
_HAPROXY_REQUEST_RE = re.compile(r" (?P<outcome>\d{3}) \d{1,12} .{0,512}? \"(?P<requestMethod>[A-Z]{3,16}) (?P<request>[^\s\"]{1,4096})", re.DOTALL)

# Drupal's syslog module: site|time|type|address|request|referer|uid|link|text.
_DRUPAL_RE = re.compile(rf"https?://[^|\s]{{1,255}}\|\d{{10}}\|(?P<act>[^|]{{1,64}})\|(?P<src>{_IP})\|(?P<request>[^|\s]{{0,2048}})\|")
_ACCESS_TIME_RE = re.compile(r"\[\d\d/[A-Z][a-z]{2}/\d{4}[: ][^\]\"]{8,24}\] \"")


def is_access_log(msg: str) -> bool:
    """Whether *msg* has the time and the quoted request of a web server's log."""
    return '"' in msg and _ACCESS_TIME_RE.search(msg) is not None


def _skip_column(msg: str, start: int) -> Optional[int]:
    """The end of the "thread |" column at *start*, if there is one.

    A login name may hold "| 192.0.2.1 - x" itself: before that are the client
    and a "-", which no column holds.
    """
    column = _ACCESS_COLUMN_RE.match(msg, start)
    if column is None or any(word == "-" or is_ip(word) for word in column.group().split()):
        return None
    return column.end()


def _access_client(msg: str) -> Optional[Fields]:
    """What an access log line states that does not fit ``_ACCESS_RE``.

    The client may be a host name, and a name or URL longer than expected.
    ``src=`` in such a line is text of the client, so only the client itself
    is read, or nothing.
    """
    if not is_access_log(msg):
        return None
    start = 0
    for _ in range(3):
        end = _skip_column(msg, start)
        if end is None:
            break
        start = end
    words = msg[start:start + 600].split(" ", 2)[:2]
    if len(words) < 2 or any(char in word for word in words for char in "=\"[|"):
        return None
    # The virtual host may come first.
    address = next(filter(None, (split_endpoint(word)[0] for word in words)), None)
    return {"src": address.partition("%")[0] if address else None}


def _web(app: str, msg: str) -> Optional[Fields]:
    match = _ACCESS_RE.match(msg) if '"' in msg else None
    if match is None and '"' in msg:
        # The client stands after the first column that fits.
        end = _skip_column(msg, 0)
        for _ in range(3):
            if end is None:
                break
            match = _ACCESS_RE.match(msg, end)
            if match:
                break
            end = _skip_column(msg, end)
    if match:
        fields: Fields = match.groupdict()
        behind = fields.pop("behind")
        if behind and (fields["src"] or "").startswith("127."):
            # A proxy on the same host passed the request on.
            fields["src"] = behind
        return fields
    client = _access_client(msg)
    if client is not None:
        return client
    if app == "haproxy" and msg.startswith("Connect from "):
        match = _HAPROXY_CONNECT_RE.match(msg)
        return match.groupdict() if match else None
    if not msg or msg[0] not in "[:0123456789abcdefh":
        # None of the formats below starts like this.
        return None
    match = _NGINX_ERROR_RE.match(msg)
    if match:
        clients = _NGINX_CLIENT_RE.findall(msg, match.end())
        if len(clients) != 1:
            # A requested path can hold ", client: 192.0.2.1" itself.
            return {}
        request = _NGINX_REQUEST_RE.search(msg, match.end())
        return {"src": clients[0], **(request.groupdict() if request else {})}
    match = _DRUPAL_RE.match(msg)
    if match:
        fields = match.groupdict()
        fields["act"] = {"access denied": "denied"}.get(fields.get("act") or "")
        return fields
    match = _HAPROXY_RE.match(msg)
    if match:
        request = _HAPROXY_REQUEST_RE.search(msg, match.end())
        return {**match.groupdict(), **(request.groupdict() if request else {})}
    return None


# -- Names and addresses --------------------------------------------------------------

_NAMED_RE = re.compile(
    rf"(?:\d\d-[A-Z][a-z]{{2}}-\d{{4}} [\d:.]{{8,16}} )?(?:(?:queries|security|query-errors): )?(?:(?:info|error): )?"
    rf"client (?:@0x[0-9a-f]{{1,16}} )?(?P<src>{_IP})#(?P<spt>\d{{1,5}})(?: \((?P<name>[^()\s]{{1,255}})\))?(?: (?P<proto>UDP|TCP))?: "
    r"(?:view [^:]{1,64}: )?(?:query(?: \(cache\))?:? '?(?P<query>[^\s'/]{1,255}))?"
)
_DNSMASQ_RE = re.compile(
    r"(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d dnsmasq\[\d{1,10}\]: )?(?:\d{1,10} \S{1,60}/\d{1,5} )?"
    rf"(?:query\[[\w=]{{1,16}}\] (?P<query>\S{{1,255}}) from (?P<src>{_IP})|forwarded (?P<forwarded>\S{{1,255}}) to (?P<dst>{_IP}))$"
)
_DHCP_RE = re.compile(
    rf"(?P<kind>DHCP[A-Z]{{3,12}}) (?:(?:for|on|of) (?P<src>{_IPV4})(?: \([\d.]{{7,15}}\))? (?:from|to) |from )"
    r"(?P<smac>[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})(?!\S)"
)


_DHCPV6_RE = re.compile(rf"[A-Z][a-z-]{{2,20}} message from (?P<src>{_IP}) port \d{{1,5}}(?=,|$)|Sending [A-Z][a-z-]{{2,20}} to (?P<dst>{_IP}) port \d{{1,5}}$")
_DHCPV6_LEASE_RE = re.compile(rf"(?:Picking pool address|Reusing lease for:|(?:Advertise|Reply) [NT]A: address) (?P<src>{_IP})(?=,|$| to client )")
_DNSMASQ_DHCP_RE = re.compile(rf"(?:\d{{1,10}} )?DHCP[A-Z]{{3,12}}\([^()\s]{{1,64}}\) (?:(?P<src>{_IPV4}) )?(?P<smac>[0-9A-Fa-f]{{2}}(?::[0-9A-Fa-f]{{2}}){{5}})(?!\S)")


def _names(app: str, msg: str) -> Optional[Fields]:
    if app.startswith("dnsmasq-dhcp"):
        match = _DNSMASQ_DHCP_RE.match(msg)
        return match.groupdict() if match else None
    if app.startswith("dhcpd"):
        match = _DHCPV6_RE.match(msg) or _DHCPV6_LEASE_RE.match(msg)
        if match:
            return match.groupdict()
        match = _DHCP_RE.match(msg)
        return {"src": match.group("src"), "smac": match.group("smac")} if match else None
    if app == "dnsmasq":
        match = _DNSMASQ_RE.match(msg)
        if match is None:
            return None
        return {"src": match.group("src"), "dst": match.group("dst"), "destinationDnsDomain": match.group("query") or match.group("forwarded")}
    match = _NAMED_RE.match(msg)
    if match is None:
        return None
    fields: Fields = match.groupdict()
    query, name = fields.pop("query"), fields.pop("name")
    fields["destinationDnsDomain"] = query or name
    if msg.endswith(" denied") or " denied (" in msg:
        fields["act"] = "denied"
    return fields


# -- Mail --------------------------------------------------------------------------------

_POSTFIX_RE = re.compile(
    r"(?:[0-9A-Za-z]{5,20}: |NOQUEUE: )?(?:warning: )?(?:(?:lost |dis)?connect(?:ion)?(?: after \S{1,32}(?: \(\d{1,12} bytes\))?)? from |client="
    r"|(?P<reject>reject: )(?:[A-Z-]{3,16} |CONNECT )?from |(?:improper command pipelining|too many errors|timeout) after \S{1,32}(?: \(\d{1,12} bytes\))? from |)"
    rf"[^\s\[\]]{{1,255}}\[(?P<src>{_IP})\](?::(?P<spt>\d{{1,5}}))?(?P<rest>.*)$",
    re.DOTALL,
)
_SASL_USER_RE = re.compile(r"sasl_username=(?P<duser>[^\s,()]{1,256})")
_DOVECOT_RE = re.compile(r"(?:[\w-]{1,32}(?:\([^)]{0,64}\))?: ){1,3}(?:Info: )?")
_DOVECOT_USER_RE = re.compile(r": user=<([^<>]{1,256})>")
_DOVECOT_ENDS_RE = re.compile(rf", rip=(?P<src>{_IP}), lip=(?P<dst>{_IP})(?=,|$)")
_EXIM_RE = re.compile(
    rf"(?:H=|\w{{1,64}} authenticator failed for )(?:[^\s()\[\]]{{1,255}} )?(?:\([^()\s]{{0,255}}\) )?\[(?P<src>{_IP})\](?::(?P<spt>\d{{1,5}}))?"
    r"(?P<rest>.*)$",
    re.DOTALL,
)
_EXIM_USER_RE = re.compile(r"\(set_id=(?P<duser>[^()]{1,256})\)$")


def _mail(app: str, msg: str) -> Optional[Fields]:
    if app.startswith("postfix"):
        match = _POSTFIX_RE.match(msg)
        if match is None:
            return None
        rest = match.group("rest")
        fields: Fields = {"src": match.group("src"), "spt": match.group("spt")}
        user = _SASL_USER_RE.search(rest)
        if user and user.group("duser") != "(unavailable)":
            fields["duser"] = user.group("duser")
        if match.group("reject") or ("SASL" in rest and "authentication failed" in rest):
            fields["act"] = "denied"
        elif "sasl_username=" in rest:
            fields["act"] = "permitted"
        return fields
    if app == "exim":
        match = _EXIM_RE.match(msg)
        if match is None:
            return None
        fields = {"src": match.group("src"), "spt": match.group("spt")}
        user = _EXIM_USER_RE.search(match.group("rest"))
        if user:
            fields["duser"] = user.group("duser")
        if "authenticator failed for" in msg[:100] or " rejected " in match.group("rest")[:400]:
            fields["act"] = "denied"
        return fields
    ends = _DOVECOT_ENDS_RE.findall(msg)
    if len(ends) != 1 or not _DOVECOT_RE.match(msg):
        return None
    fields = {"src": _plain(ends[0][0]), "dst": _plain(ends[0][1])}
    users = _DOVECOT_USER_RE.findall(msg)
    if len(users) == 1:
        fields["duser"] = users[0]
    if re.search(r"-login: (?:Info: )?Login: ", msg[:80]):
        fields["act"] = "permitted"
    elif "(auth failed, " in msg.partition(": user=<")[0]:
        fields["act"] = "denied"
    return fields


# -- File servers and VPN gateways ---------------------------------------------------------

_VSFTPD_RE = re.compile(rf"(?:\[pid \d{{1,10}}\] )?(?:\[(?P<duser>[^\]]{{1,256}})\] )?(?P<result>OK|FAIL) (?P<what>[A-Z]{{3,16}}): Client \"(?P<src>{_IP})\"")
_PROFTPD_RE = re.compile(rf"(?:\S{{1,255}} )?\([^()\s\[]{{1,255}}\[(?P<src>{_IP})\]\)(?: - |: ?)(?:USER (?P<duser>[^:]{{1,256}}): (?P<what>Login successful|no such user))?")
_PURE_FTPD_RE = re.compile(rf"\((?P<suser>[^@\s()]{{1,64}})@(?P<src>{_IP})\) \[[A-Z]{{4,8}}\] (?P<failed>Authentication failed for user \[(?P<duser>.{{1,256}})\]$)?")
_OPENVPN_RE = re.compile(rf"(?:(?P<duser>[^/\s:]{{1,256}})/)?(?:(?:TCP|UDP)[46]?\(?[A-Z]*\)?:)?(?P<src>{_IPV4}):(?P<spt>\d{{1,5}})(?= )")
_OPENVPN_ERROR_RE = re.compile(rf"TLS Error: [A-Za-z :-]{{1,100}} from \[AF_INET6?\](?P<src>{_IPV4}):(?P<spt>\d{{1,5}})$")
_CHARON_RE = re.compile(rf"\d\d\[NET\] (?:<[^<>]{{1,80}}> )?(?:received|sending) packet: from (?P<src>{_IP})\[(?P<spt>\d{{1,5}})\] to (?P<dst>{_IP})\[(?P<dpt>\d{{1,5}})\] \(")
# The older layout, by columns: node | time | code | level | node address |
# virtual host | client address | user | ...
_PULSE_COLUMNS_RE = re.compile(
    rf"(?:- - - )?\S{{1,64}} \| [\d: -]{{19}} \| \w{{1,16}} \| \w{{1,16}} \| [^|]{{0,64}}\|[^|]{{0,128}}\| (?P<src>{_IP}) \| (?P<duser>[^|]{{0,256}}?) \|"
)
_FTPD_RE = re.compile(rf"connection from (?P<src>{_IP})(?= \(|$)")
_PULSE_RE = re.compile(rf"(?:\d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d - )?\S{{1,64}} - \[(?P<src>{_IP})\] (?P<duser>[^()\[\]]{{1,256}})\([^()\[\]]{{0,128}}\)\[")


def _access(app: str, msg: str) -> Optional[Fields]:
    if app == "vsftpd":
        match = _VSFTPD_RE.match(msg)
        if match is None:
            return None
        fields: Fields = {"src": _plain(match.group("src")), "duser": match.group("duser")}
        if match.group("what") == "LOGIN":
            fields["act"] = "permitted" if match.group("result") == "OK" else "denied"
        return fields
    if app == "proftpd":
        match = _PROFTPD_RE.match(msg)
        if match is None:
            return None
        verdict = {"Login successful": "permitted", "no such user": "denied"}.get(match.group("what") or "")
        return {"src": _plain(match.group("src")), "duser": match.group("duser"), "act": verdict}
    if app == "pure-ftpd":
        match = _PURE_FTPD_RE.match(msg)
        if match is None:
            return None
        return {"src": _plain(match.group("src")), "duser": match.group("duser"), "act": "denied" if match.group("failed") else None}
    if app.startswith(("openvpn", "ovpn")):
        match = _OPENVPN_RE.match(msg) or _OPENVPN_ERROR_RE.match(msg)
    elif app == "ftpd":
        match = _FTPD_RE.match(msg)
    elif app == "charon":
        match = _CHARON_RE.match(msg)
    else:
        match = _PULSE_RE.match(msg) or _PULSE_COLUMNS_RE.match(msg)
    return match.groupdict() if match else None


# -- Linux audit --------------------------------------------------------------------------

_AUDIT_RE = re.compile(r"(?:node=\S{1,255} )?(?:type=(?P<type>[A-Z][A-Z0-9_]{2,31}) msg=)?audit\([\d.]{1,20}:\d{1,20}\): ")
_AUDIT_PAIR_RE = re.compile(r"(?:(?<=\s)|(?<=')|^)(acct|addr|exe|res|success|syscall|src|dst|laddr|lport|rport)=(\"[^\"]*\"|[^\s']*)")
_AUDIT_LOGINS = ("USER_LOGIN", "USER_AUTH", "USER_ACCT", "USER_START", "CRED_ACQ")


def _audit(app: str, msg: str) -> Optional[Fields]:
    match = _AUDIT_RE.match(msg)
    if match is None:
        return None
    # The kernel writes a value with a quote or a space in it as hex digits,
    # so nothing inside a value can look like another pair.
    pairs: Dict[str, str] = {}
    for key, value in _AUDIT_PAIR_RE.findall(msg, match.end()):
        pairs.setdefault(key, value)
    kind = match.group("type") or ""
    fields: Fields = {"outcome": pairs.get("success") or pairs.get("res"), "command": pairs.get("exe", "").strip('"')}
    if kind.startswith("MAC_IPSEC"):
        fields["src"], fields["dst"] = pairs.get("src"), pairs.get("dst")
    elif kind.startswith("CRYPTO_"):
        fields["src"], fields["spt"] = _plain(pairs.get("addr")), pairs.get("rport")
        fields["dst"], fields["dpt"] = _plain(pairs.get("laddr")), pairs.get("lport")
    elif kind.startswith(("USER_", "CRED_", "ADD_", "DEL_", "GRP_")):
        fields["src"] = _plain(pairs.get("addr"))
        account = pairs.get("acct", "")
        if account.startswith('"'):
            fields["duser"] = account.strip('"')
        elif re.fullmatch(r"(?:[0-9A-F]{2}){1,128}", account):
            fields["duser"] = bytes.fromhex(account).decode("utf-8", "replace")
        if kind in _AUDIT_LOGINS:
            fields["act"] = {"success": "permitted", "failed": "denied"}.get(pairs.get("res", ""))
    return fields


# -- JSON -----------------------------------------------------------------------------------

_NAMES = load_fields("json")
# Normalized name -> (field, rank); the lowest rank wins.
_JSON_NAMES: Dict[str, List[Tuple[str, int]]] = {}
for _field, _spellings in _NAMES["fields"].items():
    for _rank, _spelling in enumerate(_spellings):
        _JSON_NAMES.setdefault(_spelling, []).append((_field, _rank))
_UNTRUSTED = frozenset(_NAMES["untrusted"])
_WEB = frozenset(_NAMES["web"])
_REQUEST, _IN_REQUEST = frozenset(_NAMES["request"]), frozenset(_NAMES["in_request"])
_SHAPES = {
    **{_name: re.compile(r"\d{1,5}") for _name in ("spt", "dpt", "local_port", "remote_port")},
    "proto": re.compile(r"[A-Za-z][\w-]{1,15}|\d{1,3}"), "requestMethod": re.compile(r"[A-Z]{3,16}"),
    "outcome": re.compile(r"[1-5]\d\d"), "request": re.compile(r"(?:/|\w{2,10}://)\S*"),
}
_Found = Tuple[int, int, str, str, str]
_ADDRESSES = frozenset({"src", "dst", "local", "remote"})
_PORTS = frozenset({"spt", "dpt", "local_port", "remote_port"})
_OWN_FIRST = _ADDRESSES | {"suser", "duser", "act"}
_JSON_PREFIX_RE = re.compile(r"[\w-]{1,64}(?: -)?: ?(?=\{\")")
_JSON_MAX = 65536
# How much of a record is looked at; the names that matter come early.
_JSON_DEPTH, _JSON_VALUES = 5, 600


def _folded(name: str) -> str:
    return name.lower().replace("_", "").replace("-", "").replace(".", "").replace(" ", "")


@lru_cache(maxsize=16384)
def _meaning(parent: str, key: str) -> Optional[Tuple[Tuple[str, int], ...]]:
    """The fields *key* may fill, or ``None`` when a client chose what it holds.

    ``http.remote_addr`` is read as ``remote_addr`` within ``http``.
    """
    parts = [_folded(part) for part in key.split(".")]
    if not _UNTRUSTED.isdisjoint(parts):
        return None
    if key.startswith("__"):
        # What a collector adds about itself ("__SOURCE__").
        return ()
    before = parts[-2] if len(parts) > 1 else parent
    if not before:
        return (*_JSON_NAMES.get(parts[-1], ()), *_JSON_NAMES.get("." + parts[-1], ()))
    return (*_JSON_NAMES.get(before + parts[-1], ()), *_JSON_NAMES.get(parts[-1], ()))


def _json(text: str) -> Optional[Fields]:
    if len(text) > _JSON_MAX:
        return None
    try:
        data = load_json(text)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    # field -> (rank, depth, parent, value, key): the best name, then the outermost.
    best: Dict[str, _Found] = {}
    ports: Dict[str, List[_Found]] = {}
    # The flag: whether the object is part of a request.
    level: List[Tuple[str, Dict[str, Any], bool]] = [("", data, False)]
    seen, web = 0, False
    for depth in range(_JSON_DEPTH):
        inner: List[Tuple[str, Dict[str, Any], bool]] = []
        for parent, items, asked in level:
            for key, value in items.items():
                seen += 1
                if seen > _JSON_VALUES:
                    break
                meaning = _meaning(parent, key)
                if meaning is None or value is None or value == "":
                    continue
                if isinstance(value, dict):
                    name = _folded(key)
                    web = web or name in _WEB
                    if not asked or not _IN_REQUEST.isdisjoint(map(_folded, key.split("."))):
                        inner.append((name, value, asked or name in _REQUEST))
                    continue
                if isinstance(value, list) and len(value) == 1:
                    value = value[0]
                if not meaning or not isinstance(value, (str, int)) or isinstance(value, bool):
                    continue
                for field, rank in meaning:
                    if depth and field in _OWN_FIRST:
                        # An object may hold what a client sent: what the
                        # record states itself comes first.
                        rank += len(_JSON_NAMES)
                    found = (rank, depth, parent, str(value), key)
                    if field in best and best[field][:2] <= found[:2]:
                        continue
                    if field in _ADDRESSES:
                        if split_endpoint(found[3])[0] in (None, "0.0.0.0", "::"):
                            continue
                    elif field in _SHAPES and not _SHAPES[field].fullmatch(found[3]):
                        continue
                    if field in _PORTS:
                        ports.setdefault(field, []).append(found)
                    else:
                        best[field] = found
        level = inner
    if "src" in best and best["src"][1] and "remote" in best and not best["remote"][1]:
        # The same for a record that calls its client "remote_ip".
        del best["src"]
    return _json_fields(best, ports, web)


def _json_fields(best: Dict[str, _Found], ports: Dict[str, List[_Found]], web: bool) -> Fields:
    fields: Fields = {field: found[3] for field, found in best.items() if field not in _ADDRESSES}
    ends = {"src": ("src", "spt"), "dst": ("dst", "dpt")}
    local, remote = ("local", "local_port"), ("remote", "remote_port")
    if "remote" in best:
        # Who opened the connection is not stated. A server that logs a
        # request was called; an agent reports what its own host did.
        served = web or "local" not in best or "requestMethod" in best or "request" in best
        near, far = (remote, local) if served else (local, remote)
        for side, end in (("src", near), ("dst", far)):
            if side not in best and end[0] in best:
                ends[side] = end
    for side, port in (("src", "spt"), ("dst", "dpt")):
        name, port_name = ends[side]
        if name not in best:
            continue
        if name == "src" and port_name not in ports and "remote" in best and best["remote"][3] == best["src"][3]:
            # The same client under both names; the port stands with the other.
            name, port_name = remote
        fields[side], own_port = split_endpoint(best[name][3])
        # A port belongs to the address next to it.
        found = ports.get(port_name, [])
        close = [item for item in found if item[2] == best[name][2]] or found
        fields[port] = own_port or (min(close)[3] if close else None)
    if fields.get("src") and ends["src"] == ("src", "spt") and ends["dst"] == ("dst", "dpt") and best.get("dst", ())[2:] == best["src"][2:]:
        # One value under a name that fits both.
        del fields["dst"]
    return fields


_READERS: Tuple[Tuple[Tuple[str, ...], Callable[[str, str], Optional[Fields]]], ...] = (
    (("named", "dnsmasq", "dhcpd"), _names),
    (("postfix", "dovecot", "exim"), _mail),
    (("vsftpd", "proftpd", "pure-ftpd", "ftpd", "openvpn", "ovpn", "charon", "Pulse"), _access),
)
# Programs whose message is read by the rules above or not at all.
PROGRAMS: Tuple[str, ...] = tuple(name for names, _ in _READERS for name in names)


def read(app: Optional[str], msg: str, raw: str) -> Optional[Fields]:
    """Return the values stated in *msg*, or ``None`` when no rule reads it.

    An empty dict means that the message was recognized and states nothing
    that can be trusted.
    """
    program = app or ""
    for names, reader in _READERS:
        if program.startswith(names):
            return reader(program, msg) or {}
    if program in ("SFIMS", "ftd"):
        # Firepower Management Center writes the events FTD does, and some
        # releases of FTD leave the message ID out.
        return dict(from_ftd_event(msg))
    if is_access_log(msg):
        # Before the rules below: a URL may hold "audit(1.1:1):" too.
        fields = _web(program, msg)
        if fields is not None:
            return fields
    if "audit(" in msg[:320]:
        return _audit(program, msg)
    if msg.startswith("{"):
        return _json(msg)
    if msg.endswith("}"):
        # "audit -: {...}", a name the sender put before the record.
        named = _JSON_PREFIX_RE.match(msg)
        if named:
            return _json(msg[named.end():])
    if raw.startswith("{") and not msg.startswith("audit"):
        return _json(raw)
    if msg.startswith("client ") or (not program and raw[:1].isdigit()):
        # named without a syslog header, after its own time or none.
        fields = _names("named", msg) or _names("named", raw)
        if fields:
            return fields
    return _web(program, msg)


__all__: List[str] = ["PROGRAMS", "is_access_log", "read", "split_endpoint"]
