from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional, Tuple

from .utils import (
    KEY_VALUE_RE,
    JournalJSONMapping,
    convert_pri,
    guess_hostname,
    latest_past_occurrence,
    load_json,
    month_abbr_to_int,
    parse_iso8601,
    parse_key_value_pairs,
    sanitize_message,
    severity_from_word,
    timezone_from_designator,
)

logger = logging.getLogger(__name__)


@dataclass
class ParsedEvent:
    pri: Optional[int]
    facility: Optional[int]
    severity: Optional[int]
    ts: Optional[datetime]
    ts_orig: str
    host: Optional[str]
    app: Optional[str]
    pid: Optional[str]
    msgid: Optional[str]
    sd: Dict[str, Any] = field(default_factory=dict)
    msg: str = ""
    raw: str = ""
    source_hint: str = "unknown"
    # Extra named groups captured by custom patterns (line and msg kind).
    fields: Dict[str, str] = field(default_factory=dict)
    # Name of the custom line pattern that parsed the line, if any.
    pattern: Optional[str] = None
    # Name of the custom msg pattern that matched the message, if any.
    msg_pattern: Optional[str] = None


# What follows a timestamp when the sender leaves the hostname out: the
# program with its pid ("sshd[7]: "; no hostname looks like that), or the
# start of a PAN-OS record ("1,2024/01/15 ").
_NO_HOST = r"(?:[\w./-]{1,128}\[\d{1,10}\]:\s|(?:filterlog|RT_FLOW|RT_IDS):\s|[^\s,]{0,32},\d{4}[/-]\d\d[/-]\d\d[\sT])"

# A hostname. Not one: "key=value", "%CODE", "[tag]" or "name[pid]", which
# open the message of a sender that leaves the hostname out.
_HOST = r"(?:\[[0-9A-Fa-f]*[:.][0-9A-Fa-f:.]*\]|[^\s=%\[][^\s=\[]*?)"

# Some devices write the year after the time ("Dec 24 10:11:12 2026 fw1").
# What applications write after an ISO timestamp where syslog has the host:
# a level, a zone, a number, an Exim message ID, the client's address, the
# stream of a container ("stdout F "), a source of SQL Server ("spid51   ") or
# the rest of a CSV record of PostgreSQL ('UTC,"alice","shop",34 ').
_CONTAINER_STREAM = r"std(?:out|err)\s[FP]\s"
_NOT_ISO_HOST = (
    rf"(?:{_CONTAINER_STREAM}|(?:Logon|Server|Backup|spid\d{{1,6}}s?)\s{{2}})|"
    r"(?:(?:(?i:trace|debug|info|notice|warn|warning|err|error|crit|critical|alert|fatal|emerg|utc|gmt|ces?t)|[ZIWEFD]):?"
    r"|[+-]\d\d:?\d\d|\d{1,16}(?:\.\d{1,6})?%?|[|(*-]\S{0,255}|[0-9A-Za-z]{6}-[0-9A-Za-z]{6,11}-[0-9A-Za-z]{2,4}"
    r"|\d{1,3}(?:\.\d{1,3}){3}:\d{1,5}|[A-Z]{2,5},[\",\d]\S{0,255})\s|(?:CEF|LEEF):"
)
_LATE_YEAR = r"(?:\s+(?P<late_year>20\d\d)(?=\s))?"

# A program name in the journal, which may hold spaces ("Oracle Audit").
# Not one: text with a "=", or a date or address that starts the message.
_NO_TAG = r"(?!\d{1,4}[-/.]\d|(?:- )?\d,\d|1 \d{4}-|[\s%{])"
_TAG = rf"{_NO_TAG}[^:\[=%]+"

_LEVELS = "emerg|panic|alert|crit|err|error|warning|warn|notice|info|debug"
_FACILITIES = "kern|user|mail|daemon|auth|syslog|lpr|news|uucp|cron|authpriv|ftp|local[0-7]"
# BusyBox and some appliances repeat the priority as a word, before the
# hostname ("user.info host") or before the program ("host notice tmsh[7]:").
_PRIORITY_WORD = rf"(?:(?:{_FACILITIES})\.(?:{_LEVELS}))"
_LEVEL_WORD = rf"(?:(?:{_FACILITIES})\.)?(?:{_LEVELS})"
_LEVEL_PREFIX_RE = re.compile(rf"(?:(?P<facility>{_FACILITIES})\.)?(?P<level>{_LEVELS})\s+(?=\S)")

RFC3164_RE = re.compile(
    r"^(?:<(?P<pri>\d+)>)?"
    r"(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?:(?P<year>\d{4})\s+)?"
    rf"(?P<time>\d{{2}}:\d{{2}}:\d{{2}}){_LATE_YEAR}\s"
    rf"(?:(?P<priority_word>{_PRIORITY_WORD})\s+)?"
    r"(?:(?:TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\s{1,4}(?=[\w./-]{1,64}\[\d{1,10}\]:\s))?"
    rf"(?:(?={_NO_HOST})|(?P<host>{_HOST}):?\s+(?::\s+)?)"
    rf"(?:(?:(?P<level_word>{_LEVEL_WORD})\s+)?(?P<tag>{_NO_TAG}[\w\-/\.]+)(?:\[(?P<pid>[^\]]+)\])?:\s?)?"
    r"(?P<msg>.*)$"
)

# SD and MSG are separated by scanning, not regex: a greedy [.*] cannot
# distinguish an escaped \] inside a param value from the element
# terminator, and would swallow a ']' in the free-form message.
RFC5424_RE = re.compile(
    r"^<(?P<pri>\d+)>(?P<version>\d)\s"
    r"(?P<timestamp>[^\s]+)\s"
    r"(?P<host>[^\s]+)\s"
    r"(?P<app>[^\s]+)\s"
    r"(?P<procid>[^\s]+)\s"
    r"(?P<msgid>[^\s]+)\s"
    r"(?P<rest>.*)$",
    re.DOTALL,  # a message may hold line breaks when its length was stated
)

_RECORD_AFTER_HOST_RE = re.compile(r"<\d+>\d\s\S+\s(?:(?P<host>(?!(?:CEF|LEEF):)\S+)\s)?(?=(?:CEF|LEEF):\s?\d)")
# A JSON record in place of the header fields after the host, or after the
# program. No program is called '{"'.
_JSON_AFTER_HOST_RE = re.compile(
    r"<(?P<pri>\d+)>(?P<version>\d)\s(?P<timestamp>[^\s{]\S*)\s"
    r'(?:(?P<host>[^\s{]\S*)\s(?:(?P<app>[^\s{]\S*)\s(?:(?P<procid>[^\s{]\S*)\s)?)?)?(?=\{\s?")'
)
_APP_WITH_PID_RE = re.compile(r"([^\s\[\]]+)\[(\d{1,10})\]:?")
# The same record with no header, whose own fields may hold a timestamp.
# Also PAN-OS logs exported as CSV, and NetScaler without its own header.
_BARE_RECORD_RE = re.compile(
    r"(?:<(?P<pri>\d{1,3})>)?\s*(?=(?:CEF|LEEF):\s?\d|default [A-Z][A-Z_]{2,31} \d{1,20} \d{1,10} :\s"
    r"|\d?,(?P<ts>\d{4}[/-]\d\d[/-]\d\d[ T]\d\d:\d\d:\d\d(?:\.\d{1,9})?Z?),[^,]{0,32},[A-Z][A-Z0-9-]{2,31},)"
)
# A relay put its own header before an RFC 5424 message and dropped the priority.
_INNER_RFC5424_RE = re.compile(r"1 \d{4}-\d\d-\d\dT\S{8,24} \S{1,255} \S{1,48} \S{1,128} \S{1,32} ")
# Juniper releases that leave the version of RFC 5424 out.
_NO_VERSION_RE = re.compile(r"(<\d{1,3}>)(?=\d{4}-\d\d-\d\dT\S{8,24} \S{1,255} RT_\w{1,32} \S{1,128} [A-Z][A-Z0-9_]{2,63} \[)")
# "<14>1 2026-12-24 10:11:12.123 host app: ...": the version of RFC 5424, but
# a space in the time and none of the other header fields.
_VERSION_WITH_SPACED_TIME_RE = re.compile(r"(<\d{1,3}>)1 (?=\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")

# Citrix NetScaler: "<134> 12/24/2026:10:11:12 GMT ns1 0-PPE-0 : ...", where
# older releases leave the date out. The date is month first by default.
NETSCALER_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?\s*(?:[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} (?:<\w{1,16}\.\w{1,16}> )?\S{1,255} (?=\d{2}/))?(?:(?P<month>\d{2})/(?P<day>\d{2})/(?P<year>\d{4}):)?(?P<time>\d{2}:\d{2}:\d{2})\s+(?:GMT|UTC)?\s*"
    r"(?P<host>[^\s=:]{1,255})\s+(?P<msg>[\w-]{1,32} : .*)$"
)

RSYSLOG_FILE_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}(?::?\d{2})?))\s"
    rf"(?!{_NO_HOST}|{_NOT_ISO_HOST})(?P<host>{_HOST})\s"
    rf"(?P<tag>{_NO_TAG}[\w\-/\.]+)(?:\[(?P<pid>[^\]]+)\])?:\s?"
    r"(?P<msg>.*)$"
)

JOURNALCTL_SHORT_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s"
    rf"(?P<time>\d{{2}}:\d{{2}}:\d{{2}}){_LATE_YEAR}\s"
    rf"(?!{_NO_HOST}|{_PRIORITY_WORD}\s)(?P<host>{_HOST})\s"
    rf"(?P<tag>{_TAG})(?:\[(?P<pid>[^\]]+)\])?:\s?"
    r"(?P<msg>.*)$"
)

JOURNALCTL_ISO_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)(?:Z|[+-]\d{2}(?::?\d{2})?)?)\s"
    rf"(?!{_NO_HOST}|{_NOT_ISO_HOST})(?P<host>{_HOST})\s"
    rf"(?P<tag>{_TAG})(?:\[(?P<pid>[^\]]+)\])?:\s?"
    r"(?P<msg>.*)$"
)

KV_SPLIT_RE = re.compile(r"\s+|,|")

# Native Cisco format. Everything before the %CODE is optional:
#   <PRI>              absent on the console and in "show logging"
#   :                  NX-OS, and ASA in EMBLEM format
#   up to three "token: " prefixes, in the order IOS writes them: message
#                      counter, origin-id (hostname or address), sequence
#                      number; parse_cisco_seq tells them apart
#   * or .             clock not synchronized / drifting
#   timestamp          with the year after the day (IOS, ASA) or first
#                      (NX-OS), or the time since boot ("1d02h"), then an
#                      optional zone name
CISCO_SEQ_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?"
    r"(?::\s*)?"
    r"(?P<prefix>(?:[^\s%]{1,255}:\s+){0,3}?)"
    r"(?:"
    r"[*.]?"
    r"(?:(?P<year_first>\d{4})\s+)?"
    r"(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?:(?P<year>\d{4})\s+)?"
    r"(?P<time>\d{2}:\d{2}:\d{2})(?P<frac>\.\d+)?"
    r"(?:\s+(?P<tz>[A-Z]{3,4}))?:\s+"
    r"|(?P<uptime>\d{2}:\d{2}:\d{2}|\d{1,4}[ywd]\d{1,2}[wdh]):\s+"
    r")?"
    r"(?P<msg>%[A-Z][A-Za-z0-9_]*-[A-Za-z0-9_-]*\d-.*)$"
)

# Cisco Meraki: [<PRI>][1 ]epoch host type message, sometimes behind the
# header a relay added. The "1" makes it look like RFC 5424, which it is not.
MERAKI_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>\s?)?"
    r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+[^\s=]{1,255}\s+)?"
    r"(?:1\s+)?(?P<epoch>1?\d{9}(?:\.\d{1,9}|\d{3})?)\s+(?P<host>[^\s=]{1,255})\s+"
    r"(?P<type>flows|firewall|urls|events|ids-alerts|security_event|airmarshal_events"
    r"|(?:l3|l7|cellular|vpn|bridge_anyconnect_client_vpn)_firewall|ip_flow_start|ip_flow_end)\s+"
    r"(?P<msg>.*)$"
)

# What relays and capture files put in front of the original line: Kiwi
# Syslog's sender note, and the byte count of RFC 6587 framing.
_RELAY_RE = re.compile(r"(?P<pri><\d{1,3}>)?Original Address=(?P<sender>[0-9A-Fa-f:.]{2,45})\s+|\d{1,6} (?=<\d{1,3}>\s?[\dA-Z])")
_SPACED_PRI_RE = re.compile(r"(?P<pri><\d{1,3}>)\s+(?=\d{4}-|\d \d{4}-|[A-Z][a-z]{2}\s+\d{1,2}\s)")

# ISO timestamp syslog without RFC5424 framing: <PRI>ISO host [tag[pid]:] msg
ISO_SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d+)>)?"
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}(?::?\d{2})?|\s[+-]\d{2}:?\d{2}(?=\s))?)\s+"
    rf"(?:{_CONTAINER_STREAM}\s*|(?={_NO_HOST}|{_NOT_ISO_HOST})|(?P<host>{_HOST}):?\s+(?::\s+)?)"
    rf"(?:(?P<tag>(?!{_LEVEL_WORD}:){_NO_TAG}[\w\-/\.]+)(?:\[(?P<pid>[^\]]+)\])?:\s?)?"
    r"(?P<msg>.*)$"
)

_ZONE_APART_RE = re.compile(r"\s([+-]\d{2}:?\d{2})$")

# Key=value stream format (Fortinet FortiGate, Sophos XG, ...): the whole
# line is key=value pairs, optionally preceded by a PRI. Detection is done
# in _looks_like_kv_line (linear scan) rather than a repeated-group regex,
# which backtracks catastrophically on long non-matching lines.
PRI_PREFIX_RE = re.compile(r"^<(?P<pri>\d{1,3})>")


def _looks_like_kv_line(body: str) -> bool:
    matches = list(KEY_VALUE_RE.finditer(body))
    if len(matches) < 3:
        return False
    covered = sum(m.end() - m.start() for m in matches)
    # KEY_VALUE_RE excludes a trailing comma from a value, where it used to
    # be captured as part of it. Credit exactly those commas back so a
    # comma-delimited stream of short values ("a=1, b=2, c=3, d=4") scores
    # as it always did. Only commas are credited, and only in a gap that is
    # nothing but separators: crediting whitespace too would newly qualify
    # lines of prose that merely contain a few pairs.
    for current, following in zip(matches, matches[1:]):
        gap = body[current.end():following.start()]
        if gap and not gap.strip(", \t"):
            covered += gap.count(",")
    return covered >= 0.7 * len(body.strip())


def _infer_timestamp(month: int, day: int, time_str: str, *, now: Optional[datetime]) -> datetime:
    if now is None:
        now = datetime.now(timezone.utc)
    hour, minute, second = map(int, time_str.split(":"))

    def build(year: int) -> Optional[datetime]:
        try:
            return now.replace(
                year=year, month=month, day=day,
                hour=hour, minute=minute, second=second, microsecond=0,
            )
        except ValueError:  # Feb 29 in a non-leap year
            return None

    candidate = latest_past_occurrence(build, now)
    if candidate is None:
        raise ValueError(f"impossible calendar date: month={month} day={day}")
    return candidate


class ParserError(RuntimeError):
    pass


def _scan_structured_data(text: str) -> tuple[Dict[str, Any], int]:
    """Linear scan of RFC 5424 STRUCTURED-DATA at the start of ``text``.

    Returns ``(sd_dict, end_index)``. Honors the RFC's PARAM-VALUE
    escapes (``\\"``, ``\\\\``, ``\\]``), so an escaped quote or bracket
    inside a value is data, not a terminator. Malformed input never
    raises: scanning stops at the first invalid character and whatever
    follows is left for the caller (typically as the message).
    """
    data: Dict[str, Any] = {}
    i, n = 0, len(text)
    while i < n and text[i] == "[":
        j = i + 1
        id_start = j
        while j < n and text[j] not in " ]":
            j += 1
        sd_id = text[id_start:j]
        if not sd_id or "=" in sd_id:
            # Not an SD-ID; some senders leave it out.
            break
        # Accumulate this element's params locally and only merge them
        # into the result once its closing ']' is confirmed, so a
        # truncated element (e.g. `[e@1 role="admin"` with no ']') does
        # not leak partial params into the output.
        element: Dict[str, Any] = {}
        params_ok = True
        while j < n and text[j] == " ":
            j += 1
            # A space before the closing bracket ("[id a=\"1\" ]") is
            # not a new parameter — stop scanning params.
            if j < n and text[j] == "]":
                break
            name_start = j
            while j < n and text[j] not in "= ]":
                j += 1
            if j >= n or text[j] != "=" or j == name_start:
                params_ok = False
                break
            name = text[name_start:j]
            j += 1
            if j < n and text[j] == '"':
                j += 1
                buf: list = []
                closed = False
                while j < n:
                    ch = text[j]
                    if ch == "\\" and j + 1 < n and text[j + 1] in '"\\]':
                        buf.append(text[j + 1])
                        j += 2
                        continue
                    if ch == '"':
                        closed = True
                        j += 1
                        break
                    buf.append(ch)
                    j += 1
                if not closed:
                    params_ok = False
                    break
                element[f"{sd_id}.{name}"] = "".join(buf)
            else:
                # Tolerate real-world unquoted values (iut=3): the RFC
                # requires quoting, but the wild does not always comply.
                bare_start = j
                while j < n and text[j] not in " ]":
                    j += 1
                element[f"{sd_id}.{name}"] = text[bare_start:j]
        if not params_ok or j >= n or text[j] != "]":
            break
        data.update(element)  # element closed cleanly — commit it
        i = j + 1
    return data, i


def parse_structured_data(sd_raw: str) -> Dict[str, Any]:
    if sd_raw == "-":
        return {}
    data, _end = _scan_structured_data(sd_raw)
    return data


def _priority_from_words(word: Optional[str]) -> tuple[Optional[int], Optional[int]]:
    """Return ``(facility, severity)`` for "authpriv.notice" or "notice"."""
    if not word:
        return None, None
    name, _, level = word.rpartition(".")
    names = _FACILITIES.replace("|local[0-7]", "").split("|")
    if name.startswith("local"):
        return 16 + int(name[5:]), severity_from_word(level)
    return (names.index(name) if name else None), severity_from_word(level)


def _split_level(tag: Optional[str]) -> tuple[Optional[str], Optional[int], Optional[int]]:
    """Take a priority word off a program name: "authpriv.notice sudo"."""
    match = _LEVEL_PREFIX_RE.match(tag or "")
    if match is None:
        return tag, None, None
    facility, severity = _priority_from_words(match.group(0).strip())
    return tag[match.end():], facility, severity


def parse_rfc3164(line: str, *, now: Optional[datetime]) -> ParsedEvent | None:
    match = RFC3164_RE.match(line)
    if not match:
        return None
    gd = match.groupdict()
    pri = int(gd["pri"]) if gd.get("pri") else None
    facility, severity = convert_pri(pri)
    month = month_abbr_to_int(gd["month"])
    hour, minute, second = map(int, gd["time"].split(":"))
    year = gd.get("year") or gd.get("late_year")
    if year:
        ts = datetime(int(year), month, int(gd["day"]), hour, minute, second, tzinfo=timezone.utc)
        ts_orig = f"{gd['month']} {gd['day']} {year} {gd['time']}"
    else:
        ts = _infer_timestamp(month, int(gd["day"]), gd["time"], now=now)
        ts_orig = f"{gd['month']} {gd['day']} {gd['time']}"
    app = gd.get("tag")
    msg = gd.get("msg", "")
    inner = parse_rfc5424(f"<0>{msg}") if app is None and _INNER_RFC5424_RE.match(msg) else None
    if inner is not None:
        return replace(inner, pri=pri, facility=facility, severity=severity, raw=line)
    if pri is None:
        facility, severity = _priority_from_words(gd.get("priority_word") or gd.get("level_word"))
    return ParsedEvent(
        pri=pri,
        facility=facility,
        severity=severity,
        ts=ts,
        ts_orig=ts_orig,
        host=gd.get("host"),
        app=app,
        pid=gd.get("pid"),
        msgid=None,
        sd={},
        msg=msg,
        raw=line,
        source_hint="rfc3164",
    )


# PAN-OS puts its CSV right after the host: "1,2026/01/06 11:07:53,0011...".
_CSV_AFTER_HOST_RE = re.compile(r"\d{0,10},\d{4}/\d\d/\d\d")


def parse_rfc5424(line: str) -> ParsedEvent | None:
    json_record = _JSON_AFTER_HOST_RE.match(line)
    match = json_record or RFC5424_RE.match(line)
    if not match:
        return None
    gd = match.groupdict()
    if json_record:
        gd = {"msgid": "-", "rest": line[json_record.end():], **{key: value or "-" for key, value in gd.items()}}
    pri = int(gd["pri"]) if gd.get("pri") else None
    facility, severity = convert_pri(pri)
    # NILVALUE ("-") is a valid RFC 5424 timestamp meaning "unknown". A
    # malformed or ambiguous value keeps ts=None rather than aborting the
    # event (the never-drop-a-line contract, including forced mode).
    ts = None
    if gd["timestamp"] != "-":
        try:
            ts = parse_iso8601(gd["timestamp"])
        except (ValueError, OverflowError, OSError):
            ts = None
    rest = gd.get("rest") or ""
    with_pid = _APP_WITH_PID_RE.fullmatch(gd["app"])
    if with_pid:
        # The program of the older format, "sshd[7]:".
        gd["app"] = with_pid.group(1)
        if gd["procid"] == "-":
            gd["procid"] = with_pid.group(2)
    if _CSV_AFTER_HOST_RE.fullmatch(gd["app"]) and not json_record:
        rest = line[match.start("app"):]
        gd["app"] = gd["procid"] = gd["msgid"] = "-"
    record = _RECORD_AFTER_HOST_RE.match(line)
    if record:
        # A CEF or LEEF record in place of the remaining header fields.
        gd["app"] = gd["procid"] = gd["msgid"] = "-"
        gd["host"] = record.group("host") or "-"
        rest = line[record.end():]
    if rest.startswith("[") and not record:
        sd, end = _scan_structured_data(rest)
        msg = rest[end:]
        if msg.startswith(" "):
            msg = msg[1:]
    elif (rest == "-" or rest.startswith("- ")) and not record:
        sd, msg = {}, rest[2:]
    else:
        sd, msg = {}, rest
    return ParsedEvent(
        pri=pri,
        facility=facility,
        severity=severity,
        ts=ts,
        ts_orig=gd["timestamp"],
        host=None if gd["host"] == "-" else gd["host"],
        app=None if gd["app"] == "-" else gd["app"].rstrip(":") or None,
        pid=None if gd["procid"] == "-" else gd["procid"],
        msgid=None if gd["msgid"] == "-" else gd["msgid"],
        sd=sd,
        msg=msg,
        raw=line,
        source_hint="rfc5424",
    )


def _first_value(data: Dict[str, Any], *keys: str) -> Any:
    """Return the first of *keys* that holds a value, or ``None``.

    Unlike ``data.get(a) or data.get(b)`` this keeps a numeric 0, which is
    the emergency level for a priority; null and "" count as absent.
    """
    for key in keys:
        value = data.get(key)
        if value is not None and value != "":
            return value
    return None


def _json_text(value: Any) -> str:
    """Return a JSON field as text, decoding journald's array forms.

    ``journalctl -o json`` prints a field with non-printable bytes as an
    array of byte values, a repeated field as an array of its values, and a
    field too large to print as null.
    """
    if value is None:
        return ""
    if isinstance(value, list):
        if value and all(type(item) is int and 0 <= item <= 255 for item in value):
            return bytes(value).decode("utf-8", "replace")
        return " ".join(
            _json_text(item) if isinstance(item, list) and all(type(i) is int for i in item) else str(item)
            for item in value
            if item is not None
        )
    return str(value)


def parse_rsyslog_json(line: str) -> ParsedEvent | None:
    try:
        data = load_json(line)
    except ValueError:
        return None
    pri = _first_value(data, "pri", "syslogpriority")
    pri = int(pri) if pri is not None and not isinstance(pri, (dict, list)) else None
    facility, severity = convert_pri(pri)
    # Each alias is tried independently: an invalid value in an earlier
    # key must not mask a valid one in a later key.
    ts = None
    timestamp = ""
    for ts_key in ("timestamp", "timegenerated", "@timestamp", "timereported"):
        raw_ts = data.get(ts_key)
        if not raw_ts:
            continue
        if not timestamp:
            timestamp = str(raw_ts)  # first present value, for ts_orig
        try:
            ts = parse_iso8601(raw_ts)
            timestamp = str(raw_ts)
            break
        except (ValueError, OverflowError, OSError):
            continue
    # JSON values may be any scalar (e.g. "message": 123); coerce to str
    # so downstream sanitization/slicing never sees a non-string.
    host = data.get("hostname") or data.get("host")
    if isinstance(host, dict):
        # Elastic Beats describe the host in an object.
        host = host.get("name") or host.get("hostname")
    host = str(host) if isinstance(host, (str, int)) else None
    app = data.get("app-name") or data.get("programname")
    app = str(app) if app is not None else None
    if app is None and isinstance(data.get("syslogtag"), str):
        # "nginx:" or "app[123]:" -> "nginx" / "app"
        app = data["syslogtag"].rstrip(":").split("[")[0] or None
    pid = data.get("procid") or data.get("pid")
    msg = _json_text(_first_value(data, "msg", "message"))
    if "msg" in data and msg.startswith(" "):
        # rsyslog's msg property keeps the space that separates the tag from
        # the message in RFC 3164 ("nginx: GET /" -> " GET /"); the other
        # parsers drop that separator, so do the same here.
        msg = msg[1:]
    sd = {k: v for k, v in data.items() if isinstance(k, str) and k.startswith("structured-data")}
    return ParsedEvent(
        pri=pri,
        facility=facility,
        severity=severity,
        ts=ts,
        ts_orig=timestamp or "",
        host=host,
        app=app,
        pid=str(pid) if pid is not None else None,
        msgid=data.get("msgid"),
        sd=sd,
        msg=msg,
        raw=line,
        source_hint="rsyslog",
    )


def parse_rsyslog_file(line: str) -> ParsedEvent | None:
    match = RSYSLOG_FILE_RE.match(line)
    if not match:
        return None
    gd = match.groupdict()
    ts = parse_iso8601(gd["timestamp"])
    pri = None
    facility, severity = convert_pri(pri)
    return ParsedEvent(
        pri=pri,
        facility=facility,
        severity=severity,
        ts=ts,
        ts_orig=gd["timestamp"],
        host=gd.get("host"),
        app=gd.get("tag"),
        pid=gd.get("pid"),
        msgid=None,
        sd={},
        msg=gd.get("msg", ""),
        raw=line,
        source_hint="rsyslog",
    )


# A JSON object must carry at least one journald-style key to be claimed
# by this parser; otherwise generic JSON (e.g. rsyslog's @timestamp/host
# shape) would be swallowed into an all-empty event instead of falling
# through to the rsyslog parser.
_JOURNALD_NATIVE_KEYS = (
    "MESSAGE",
    "__REALTIME_TIMESTAMP",
    "_HOSTNAME",
    "SYSLOG_IDENTIFIER",
    "_PID",
    "PRIORITY",
)
# Every lowercase alias the parser body reads must also gate, or explicit
# --mode journald_json rejects records it can parse.
_JOURNALD_ALIAS_KEYS = ("timestamp", "hostname", "app-name", "priority", "pid", "msg")
# Keys only rsyslog emits: a record matched purely via the lowercase
# aliases but carrying one of these belongs to parse_rsyslog_json, which
# reads fields (message, programname, ...) journald would drop.
_RSYSLOG_MARKER_KEYS = (
    "@timestamp",
    "message",
    "programname",
    "syslogtag",
    "timegenerated",
    "timereported",
    "syslogpriority",
)


def parse_journalctl_json(line: str) -> ParsedEvent | None:
    try:
        data = load_json(line)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    if not any(key in data for key in _JOURNALD_NATIVE_KEYS):
        if not any(key in data for key in _JOURNALD_ALIAS_KEYS):
            return None
        if any(key in data for key in _RSYSLOG_MARKER_KEYS):
            return None
    pri_raw = _first_value(data, "PRIORITY", "priority")
    if isinstance(pri_raw, (dict, list)):
        return None  # another product's record, where the priority is an object
    pri = int(pri_raw) if pri_raw is not None else None
    facility, severity = convert_pri(pri)
    ts = None
    ts_orig = str(data.get("__REALTIME_TIMESTAMP") or data.get("timestamp") or "")
    realtime = data.get("__REALTIME_TIMESTAMP")
    if realtime is not None and str(realtime).isdigit():
        # journald's __REALTIME_TIMESTAMP is always microseconds since
        # the epoch, regardless of digit count — a pre-2001 value has
        # fewer than 16 digits, which parse_iso8601's precision dispatch
        # would reject as ambiguous. Scale it explicitly.
        try:
            micros = int(realtime)
            ts = datetime.fromtimestamp(micros // 1_000_000, tz=timezone.utc).replace(
                microsecond=micros % 1_000_000
            )
        except (ValueError, OverflowError, OSError):
            ts = None
    else:
        raw_ts = data.get("timestamp")
        if raw_ts:
            try:
                ts = parse_iso8601(raw_ts)
            except (ValueError, OverflowError, OSError):
                ts = None
    # Coerce JSON scalars to str, as in parse_rsyslog_json.
    host = data.get("_HOSTNAME") or data.get("hostname")
    host = str(host) if host is not None else None
    app = data.get("SYSLOG_IDENTIFIER") or data.get("app-name")
    app = str(app) if app is not None else None
    pid = data.get("_PID") or data.get("pid")
    msg = _json_text(_first_value(data, "MESSAGE", "msg"))
    sd = JournalJSONMapping(data).to_structured_data()
    return ParsedEvent(
        pri=pri,
        facility=facility,
        severity=severity,
        ts=ts,
        ts_orig=ts_orig,
        host=host,
        app=app,
        pid=str(pid) if pid is not None else None,
        msgid=None,
        sd=sd,
        msg=msg,
        raw=line,
        source_hint="journald",
    )


def parse_journalctl_short(line: str, *, now: Optional[datetime]) -> ParsedEvent | None:
    match = JOURNALCTL_SHORT_RE.match(line)
    if not match:
        return None
    gd = match.groupdict()
    month = month_abbr_to_int(gd["month"])
    year = gd.get("late_year")
    if year:
        hour, minute, second = map(int, gd["time"].split(":"))
        ts = datetime(int(year), month, int(gd["day"]), hour, minute, second, tzinfo=timezone.utc)
        ts_orig = f"{gd['month']} {gd['day']} {year} {gd['time']}"
    else:
        ts = _infer_timestamp(month, int(gd["day"]), gd["time"], now=now)
        ts_orig = f"{gd['month']} {gd['day']} {gd['time']}"
    app, facility, severity = _split_level(gd.get("tag"))
    return ParsedEvent(
        pri=None,
        facility=facility,
        severity=severity,
        ts=ts,
        ts_orig=ts_orig,
        host=gd.get("host"),
        app=app,
        pid=gd.get("pid"),
        msgid=None,
        sd={},
        msg=gd.get("msg", ""),
        raw=line,
        source_hint="journald",
    )


def parse_journalctl_iso(line: str) -> ParsedEvent | None:
    match = JOURNALCTL_ISO_RE.match(line)
    if not match:
        return None
    gd = match.groupdict()
    ts = parse_iso8601(gd["timestamp"])
    app, facility, severity = _split_level(gd.get("tag"))
    return ParsedEvent(
        pri=None,
        facility=facility,
        severity=severity,
        ts=ts,
        ts_orig=gd["timestamp"],
        host=gd.get("host"),
        app=app,
        pid=gd.get("pid"),
        msgid=None,
        sd={},
        msg=gd.get("msg", ""),
        raw=line,
        source_hint="journald",
    )


def _split_cisco_prefix(prefix: str) -> tuple[Optional[str], Optional[str]] | None:
    """Return ``(host, sequence)`` from the "token: " prefixes of a Cisco line.

    Numeric tokens are counters; the last one wins, because IOS writes the
    syslog message counter first and the sequence number, which is also
    what "show logging" prints, last. At most one other token is allowed,
    the origin-id. Returns ``None`` when the prefix is not a Cisco one.
    """
    from .adaptive import _valid_host

    host = seq = None
    for token in prefix.split():
        token = token[:-1]
        if token.isdigit():
            seq = token
        elif token.startswith("*"):
            # The task that logged it, on a wireless controller.
            continue
        elif host is None and _valid_host(token):
            host = token
        else:
            return None
    return host, seq


def parse_cisco_seq(line: str, *, now: Optional[datetime]) -> ParsedEvent | None:
    match = CISCO_SEQ_RE.match(line)
    if not match:
        return None
    gd = match.groupdict()
    split = _split_cisco_prefix(gd["prefix"])
    if split is None:
        return None
    host, seq = split
    pri = int(gd["pri"]) if gd.get("pri") else None
    facility, severity = convert_pri(pri)
    ts = None
    ts_orig = gd.get("uptime") or ""
    if gd.get("month"):
        month = month_abbr_to_int(gd["month"])
        hour, minute, second = map(int, gd["time"].split(":"))
        # Pad/truncate the digits to six places; going through float() loses a
        # microsecond on values such as ".0157".
        microsecond = int(gd["frac"][1:7].ljust(6, "0")) if gd.get("frac") else 0
        year = gd.get("year_first") or gd.get("year")
        if year:
            ts = datetime(int(year), month, int(gd["day"]), hour, minute, second, microsecond, tzinfo=timezone.utc)
        else:
            ts = _infer_timestamp(month, int(gd["day"]), gd["time"], now=now).replace(microsecond=microsecond)
        # The clock zone shown by "service timestamps ... show-timezone". An
        # unknown or ambiguous name keeps the previous reading as UTC.
        zone = timezone_from_designator(gd.get("tz"))
        if zone is not None:
            ts = ts.replace(tzinfo=zone)
        ts_orig = f"{gd['month']} {gd['day']} {gd['time']}"
        if gd.get("year_first"):
            ts_orig = f"{year} {ts_orig}{gd.get('frac') or ''}"
    return ParsedEvent(
        pri=pri,
        facility=facility,
        severity=severity,
        ts=ts,
        ts_orig=ts_orig,
        host=host,
        app=None,
        pid=None,
        msgid=None,
        sd={"cisco.sequence": seq} if seq else {},
        msg=gd.get("msg", ""),
        raw=line,
        source_hint="cisco",
    )


def parse_bare_record(line: str) -> ParsedEvent | None:
    match = _BARE_RECORD_RE.match(line)
    if not match:
        return None
    pri = int(match.group("pri")) if match.group("pri") else None
    facility, severity = convert_pri(pri)
    ts_orig = match.group("ts") or ""
    try:
        ts = parse_iso8601(ts_orig.replace("/", "-")) if ts_orig else None
    except ValueError:
        ts = None
    return ParsedEvent(
        pri=pri, facility=facility, severity=severity, ts=ts, ts_orig=ts_orig, host=None, app=None, pid=None, msgid=None,
        sd={}, msg=line[match.end():], raw=line, source_hint="record",
    )


def parse_netscaler(line: str) -> ParsedEvent | None:
    match = NETSCALER_RE.match(line)
    if not match:
        return None
    gd = match.groupdict()
    pri = int(gd["pri"]) if gd.get("pri") else None
    facility, severity = convert_pri(pri)
    ts = None
    if gd.get("year"):
        hour, minute, second = map(int, gd["time"].split(":"))
        first, other = int(gd["month"]), int(gd["day"])
        # "set audit syslogParams -dateFormat DDMMYYYY" swaps the two, which
        # shows only when the day is above 12.
        month, day = (other, first) if first > 12 else (first, other)
        ts = datetime(int(gd["year"]), month, day, hour, minute, second, tzinfo=timezone.utc)
    return ParsedEvent(
        pri=pri, facility=facility, severity=severity, ts=ts,
        ts_orig=f"{gd['month']}/{gd['day']}/{gd['year']}:{gd['time']}" if ts else gd["time"],
        host=gd["host"], app=None, pid=None, msgid=None, sd={}, msg=gd["msg"], raw=line, source_hint="netscaler",
    )


def parse_meraki(line: str) -> ParsedEvent | None:
    match = MERAKI_RE.match(line)
    if not match:
        return None
    gd = match.groupdict()
    pri = int(gd["pri"]) if gd.get("pri") else None
    facility, severity = convert_pri(pri)
    seconds, _, fraction = gd["epoch"].partition(".")
    if len(seconds) > 10:
        seconds, fraction = seconds[:10], seconds[10:]  # milliseconds
    ts = datetime.fromtimestamp(int(seconds), tz=timezone.utc).replace(microsecond=int(fraction[:6].ljust(6, "0")))
    return ParsedEvent(
        pri=pri,
        facility=facility,
        severity=severity,
        ts=ts,
        ts_orig=gd["epoch"],
        host=gd["host"],
        app=gd["type"],
        pid=None,
        msgid=None,
        sd={},
        msg=gd["msg"],
        raw=line,
        source_hint="meraki",
    )


def parse_iso_syslog(line: str) -> ParsedEvent | None:
    match = ISO_SYSLOG_RE.match(line)
    if not match:
        return None
    gd = match.groupdict()
    pri = int(gd["pri"]) if gd.get("pri") else None
    facility, severity = convert_pri(pri)
    try:
        ts = parse_iso8601(_ZONE_APART_RE.sub(r"\1", gd["timestamp"]))
    except ValueError:
        return None
    return ParsedEvent(
        pri=pri,
        facility=facility,
        severity=severity,
        ts=ts,
        ts_orig=gd["timestamp"],
        host=gd.get("host"),
        app=gd.get("tag"),
        pid=gd.get("pid"),
        msgid=None,
        sd={},
        msg=gd.get("msg", ""),
        raw=line,
        source_hint="iso_syslog",
    )


def parse_kv_stream(line: str) -> ParsedEvent | None:
    pri = None
    body = line
    pri_match = PRI_PREFIX_RE.match(line)
    if pri_match:
        pri = int(pri_match.group("pri"))
        body = line[pri_match.end():]
    if not _looks_like_kv_line(body):
        return None
    facility, severity = convert_pri(pri)
    pairs = parse_key_value_pairs(body)
    if len(pairs) < 3:
        return None

    # Device key names are commonly emitted in uppercase. Use a folded
    # metadata view for parsing while preserving the exact originals in the
    # message/normalizer. An explicitly lowercase spelling wins collisions.
    pairs_ci: Dict[str, str] = {}
    for key, value in pairs.items():
        pairs_ci.setdefault(key.lower(), value)
    for key, value in pairs.items():
        if key == key.lower():
            pairs_ci[key] = value

    # Timestamp candidates in preference order, each falling through to
    # the next when absent or unparseable (an invalid ts= must not mask
    # a valid eventtime=). Overflow/OSError cover out-of-range epoch
    # values, which must never abort explicit kv-mode processing.
    # ts_orig records the candidate that actually parsed.
    ts = None
    ts_orig = ""
    if pairs_ci.get("date") and pairs_ci.get("time"):
        try:
            ts = parse_iso8601(f"{pairs_ci['date']}T{pairs_ci['time']}")
            ts_orig = f"{pairs_ci['date']} {pairs_ci['time']}"
        except (ValueError, OverflowError, OSError):
            ts = None
    if ts is None:
        # Each ISO alias tried independently: an invalid ts= must not
        # mask a valid timestamp= or datetime=.
        for iso_key in ("ts", "timestamp", "datetime"):
            raw_iso = pairs_ci.get(iso_key)
            if not raw_iso:
                continue
            try:
                ts = parse_iso8601(raw_iso)
                ts_orig = raw_iso
                break
            except (ValueError, OverflowError, OSError):
                continue
    if ts is None and pairs_ci.get("eventtime", "").isdigit():
        try:
            # Full value: parse_iso8601 dispatches on digit count
            # (10/13/16/19), so Fortinet's 19-digit nanoseconds no
            # longer need lossy [:16] truncation.
            ts = parse_iso8601(pairs_ci["eventtime"])
            ts_orig = pairs_ci["eventtime"]
        except (ValueError, OverflowError, OSError):
            ts = None
    if not ts_orig:
        ts_orig = (
            f"{pairs_ci.get('date', '')} {pairs_ci.get('time', '')}".strip()
            or pairs_ci.get("ts")
            or pairs_ci.get("timestamp")
            or pairs_ci.get("datetime")
            or ""
        )
    if ts is not None and ts.tzinfo is None:
        # Apply the zone the record supplies (tz="-0500", timezone="CEST").
        # An invalid or ambiguous one is ignored, keeping the naive
        # timestamp rather than dropping the event.
        zone = timezone_from_designator(pairs_ci.get("tz") or pairs_ci.get("timezone"))
        if zone is not None:
            ts = ts.replace(tzinfo=zone)

    host = (
        pairs_ci.get("devname")
        or pairs_ci.get("device_name")
        or pairs_ci.get("dvchost")
        or pairs_ci.get("devid")
        or pairs_ci.get("device_id")
    )
    return ParsedEvent(
        pri=pri,
        facility=facility,
        severity=severity,
        ts=ts,
        ts_orig=ts_orig,
        host=host,
        app=pairs_ci.get("type") or pairs_ci.get("log_type"),
        pid=None,
        msgid=pairs_ci.get("logid") or pairs_ci.get("log_id"),
        sd={},
        msg=body.strip(),
        raw=line,
        source_hint="kv",
    )


PARSERS = {
    "rfc3164": parse_rfc3164,
    "rfc5424": parse_rfc5424,
    "rsyslog_json": parse_rsyslog_json,
    "rsyslog_file": parse_rsyslog_file,
    "journald_json": parse_journalctl_json,
    "journald_short": parse_journalctl_short,
    "journald_iso": parse_journalctl_iso,
    "cisco_seq": parse_cisco_seq,
    "iso_syslog": parse_iso_syslog,
    "kv": parse_kv_stream,
    "meraki": parse_meraki,
    "netscaler": parse_netscaler,
    "record": parse_bare_record,
}


def _call_parser(parser, line: str, *, now: Optional[datetime] = None):
    try:
        code = parser.__code__
        # Only real parameter names — co_varnames also lists locals, and a
        # registered fn(line) with a local called "now" must keep working.
        arg_names = code.co_varnames[: code.co_argcount + code.co_kwonlyargcount]
        takes_now = "now" in arg_names
    except AttributeError:
        takes_now = False
    return parser(line, now=now) if takes_now else parser(line)


# In this order. The test is a cheap one, if any: a parser returns ``None`` for
# a line that is not in its format.
_DETECTORS: Tuple[Tuple[str, Optional[Callable[[str], bool]]], ...] = (
    ("record", lambda s: "EF:" in s[:16] or s[:8].lstrip("<0123456789> ")[:1] in (",", "d")),
    ("meraki", None),
    ("netscaler", lambda s: " : " in s[:320]),
    ("journald_json", lambda s: s.lstrip().startswith("{")),
    ("rsyslog_json", lambda s: s.lstrip().startswith("{")),
    ("rfc5424", lambda s: s.startswith("<") and ">" in s[:10]),
    ("rsyslog_file", None),
    ("journald_iso", None),
    ("iso_syslog", None),
    # Header-based parsers run BEFORE kv: a normal RFC3164/journald line
    # whose *message* carries key=value pairs (containerd, dockerd,
    # NetworkManager, ...) must be claimed by its syslog parser, not the kv
    # format. Genuine kv streams (Fortinet, Sophos) start with date=/device=
    # and match none of these headers, so they still fall through to kv.
    ("cisco_seq", None),
    ("journald_short", None),
    ("rfc3164", None),
    ("kv", lambda s: "=" in s[:80]),
)


def autodetect_and_parse(line: str, *, mode: Optional[str] = None, now: Optional[datetime] = None) -> ParsedEvent:
    from . import custom

    if mode:
        parser = PARSERS.get(mode) or custom.get_registered(mode)
        if parser is None:
            raise ParserError(f"Unknown parser mode: {mode}")
        try:
            result = _call_parser(parser, line, now=now)
        except ParserError:
            raise
        except Exception as exc:
            # A forced parser that crashes on a line (often a register_parser()
            # function) rejects that line rather than the whole stream: callers
            # handle one exception type, and the CLI converts the line raw.
            raise ParserError(f"Parser '{mode}' failed: {type(exc).__name__}: {exc}") from exc
        if result is None:
            raise ParserError(f"Parser '{mode}' could not parse line")
        return result

    result = custom.custom_parse(line, "before", now=now)
    if result is not None:
        return result

    # The parsers see the line as its sender wrote it; ``raw`` stays as received.
    original, sender = line, None
    relay = _RELAY_RE.match(line) if line[:1].isdigit() or "Original Address=" in line[:40] else None
    if relay:
        sender = relay.group("sender")
        line = (relay.group("pri") or "") + line[relay.end():]
    spaced = _SPACED_PRI_RE.match(line) if "> " in line[:6] else None
    if spaced:
        line = _NO_VERSION_RE.sub(r"\g<1>1 ", spaced.group("pri") + line[spaced.end():], count=1)
    elif ">1 " in line[:7]:
        line = _VERSION_WITH_SPACED_TIME_RE.sub(r"\g<1>", line, count=1)

    def as_received(event: ParsedEvent) -> ParsedEvent:
        event.raw = original
        if sender is not None and event.host is None:
            event.host = sender
        if event.host and event.host[0] == "[" and event.host[-1] == "]":
            event.host = event.host[1:-1]
        return event

    for key, detector in _DETECTORS:
        try:
            if detector is None or detector(line):
                parser = PARSERS[key]
                result = parser(line, now=now) if "now" in parser.__code__.co_varnames else parser(line)
                if result is not None:
                    return as_received(result)
        except (ValueError, OverflowError) as exc:
            # The line looks like this format but carries an impossible
            # value, such as a timestamp offset of -30:00. That is untrusted
            # input, not a bug: try the next parser without a traceback,
            # which would otherwise let any sender flood the log per line.
            logger.debug("Parser %s rejected line: %s", key, exc)
            continue
        except Exception:
            logger.exception("Parser %s failed for line", key)
            continue

    result = custom.custom_parse(original, "after", now=now)
    if result is not None:
        return result

    # Nothing known matched: let the adaptive detector analyze the line and
    # synthesize a reusable pattern before giving up.
    from .adaptive import adaptive_parse

    try:
        adaptive_event = adaptive_parse(line, now=now)
    except Exception:
        logger.exception("Adaptive parser failed for line")
        adaptive_event = None
    if adaptive_event is not None:
        return as_received(adaptive_event)

    # Fallback to raw message if nothing matches. A leading <PRI> is still
    # honored so facility/severity survive for non-standard formats.
    logger.debug("Falling back to raw parser for line: %s", line)
    pri = None
    body = line
    pri_match = re.match(r"^<(\d{1,3})>", line)
    if pri_match:
        pri = int(pri_match.group(1))
        body = line[pri_match.end():]
    facility, severity = convert_pri(pri)
    return ParsedEvent(
        pri=pri,
        facility=facility,
        severity=severity,
        ts=None,
        ts_orig="",
        host=sender or guess_hostname(),
        app=None,
        pid=None,
        msgid=None,
        sd={},
        msg=sanitize_message(body),
        raw=original,
        source_hint="unknown",
    )


__all__ = [
    "ParsedEvent",
    "ParserError",
    "autodetect_and_parse",
]
