"""Windows events that a collector sent over syslog.

Read in the three forms collectors write: the event's own XML, the JSON of
Winlogbeat, and flat JSON as NXLog writes it. The data items of an event
carry the same names in all of them.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional
from xml.sax.saxutils import unescape

from .utils import load_json

Fields = Dict[str, Optional[str]]

_XML_START_RE = re.compile(r"\s*<Event[ >]")
_PROVIDER_RE = re.compile(r"<Provider Name=(['\"])(?P<value>[^'\"<>]{1,256})\1")
_ID_RE = re.compile(r"<EventID[^<>]{0,64}>(?P<value>\d{1,9})<")
_COMPUTER_RE = re.compile(r"<Computer>(?P<value>[^<>]{1,255})<")
_RECORD_RE = re.compile(r"<EventRecordID>(?P<value>\d{1,20})<")
_KEYWORDS_RE = re.compile(r"<Keywords>0x(?P<value>[0-9A-Fa-f]{1,16})<")
# "<" is escaped inside a value, so a value cannot look like another item.
_DATA_RE = re.compile(r"<Data Name=(['\"])(?P<name>[A-Za-z0-9_ .-]{1,128})\1>(?P<value>[^<]*)</Data>")

_FAILURE, _SUCCESS = 0x10000000000000, 0x20000000000000
_JSON_MAX = 262144

# Event data -> CEF, best first.
_KEYS = (
    ("src", ("IpAddress", "SourceAddress", "ClientAddress", "SourceIp", "ClientIP")),
    ("spt", ("IpPort", "SourcePort", "ClientPort")),
    ("dst", ("DestAddress", "DestinationIp")),
    ("dpt", ("DestPort", "DestinationPort")),
    ("proto", ("Protocol",)),
    ("duser", ("TargetUserName",)),
    ("suser", ("SubjectUserName", "User")),
    ("shost", ("WorkstationName", "Workstation")),
    ("dproc", ("NewProcessName",)),
    ("sproc", ("ProcessName", "ParentProcessName", "Application", "Image")),
    ("reason", ("FailureReason", "Status")),
    ("command", ("CommandLine",)),
)
_NOTHING = frozenset({"", "-", "0", "0x0", "::", "0.0.0.0", "N/A"})

# What the common security events are called in Event Viewer.
_AUDIT_NAMES = {
    "4624": "An account was successfully logged on", "4625": "An account failed to log on", "4634": "An account was logged off",
    "4647": "User initiated logoff", "4648": "A logon was attempted using explicit credentials",
    "4656": "A handle to an object was requested", "4662": "An operation was performed on an object",
    "4663": "An attempt was made to access an object", "4672": "Special privileges assigned to new logon",
    "4673": "A privileged service was called", "4688": "A new process has been created", "4689": "A process has exited",
    "4697": "A service was installed in the system", "4698": "A scheduled task was created", "4719": "System audit policy was changed",
    "4720": "A user account was created", "4722": "A user account was enabled", "4723": "An attempt was made to change an account's password",
    "4724": "An attempt was made to reset an account's password", "4725": "A user account was disabled",
    "4726": "A user account was deleted", "4728": "A member was added to a security-enabled global group",
    "4732": "A member was added to a security-enabled local group", "4740": "A user account was locked out",
    "4756": "A member was added to a security-enabled universal group", "4767": "A user account was unlocked",
    "4768": "A Kerberos authentication ticket (TGT) was requested", "4769": "A Kerberos service ticket was requested",
    "4771": "Kerberos pre-authentication failed", "4776": "The computer attempted to validate the credentials for an account",
    "5140": "A network share object was accessed", "5145": "A network share object was checked for access",
    "5156": "The Windows Filtering Platform has permitted a connection", "5157": "The Windows Filtering Platform has blocked a connection",
    "5158": "The Windows Filtering Platform has permitted a bind to a local port",
}
_VERDICTS = {
    "4624": "permitted", "4625": "denied", "4771": "denied", "5156": "permitted", "5157": "denied",
}


def _event(provider: str, code: str, computer: Optional[str], record: Optional[str], outcome: Optional[str],
           data: Mapping[str, Any], message: str) -> Fields:
    fields: Fields = {"event_code": code, "cat": provider, "dvchost": computer, "externalId": record, "outcome": outcome}
    for name, keys in _KEYS:
        for key in keys:
            value = data.get(key)
            if isinstance(value, (str, int)) and str(value).strip() not in _NOTHING:
                fields[name] = str(value).strip()
                break
    source = fields.get("src") or ""
    if source.lower().startswith("::ffff:") and "." in source:
        fields["src"] = source[7:]
    if provider == "Microsoft-Windows-Security-Auditing":
        fields["act"] = _VERDICTS.get(code)
        fields["event_name"] = _AUDIT_NAMES.get(code)
    if not fields.get("event_name"):
        first = message.strip().splitlines()[0].strip() if message.strip() else ""
        fields["event_name"] = first[:200] or f"{provider} {code}"
    return fields


def _find(pattern: "re.Pattern[str]", text: str) -> Optional[str]:
    match = pattern.search(text)
    return unescape(match.group("value"), {"&quot;": '"', "&apos;": "'"}) if match else None


def _read_xml(text: str) -> Optional[Fields]:
    # The system part comes first and is written by Windows alone.
    system, _, rest = text.partition("</System>")
    provider, code = _find(_PROVIDER_RE, system), _find(_ID_RE, system)
    if provider is None or code is None:
        return None
    data: Dict[str, str] = {}
    for match in _DATA_RE.finditer(rest):
        data.setdefault(match.group("name"), unescape(match.group("value"), {"&quot;": '"', "&apos;": "'", "&#xD;": "", "&#xA;": "\n"}))
    keywords = int(_find(_KEYWORDS_RE, system) or "0", 16)
    outcome = "failure" if keywords & _FAILURE else "success" if keywords & _SUCCESS else None
    return _event(provider, code, _find(_COMPUTER_RE, system), _find(_RECORD_RE, system), outcome, data, "")


def _text(value: Any) -> Optional[str]:
    return str(value) if isinstance(value, (str, int)) and not isinstance(value, bool) else None


def _read_json(text: str) -> Optional[Fields]:
    if len(text) > _JSON_MAX:
        return None
    try:
        record = load_json(text)
    except ValueError:
        return None
    if not isinstance(record, dict):
        return None
    message = _text(record.get("message")) or _text(record.get("Message")) or ""
    beat = record.get("winlog")
    if isinstance(beat, dict):
        provider, code = _text(beat.get("provider_name")), _text(beat.get("event_id"))
        computer, number = _text(beat.get("computer_name")), _text(beat.get("record_id"))
        data = beat.get("event_data")
        event = record.get("event")
        outcome = _text(event.get("outcome")) if isinstance(event, dict) else None
    else:
        provider, code = _text(record.get("SourceName")), _text(record.get("EventID"))
        computer, number = _text(record.get("Hostname")), _text(record.get("RecordNumber"))
        data = record
        outcome = {"AUDIT_SUCCESS": "success", "AUDIT_FAILURE": "failure"}.get(_text(record.get("EventType")) or "")
    if not provider or not code or not code.isdigit():
        return None
    if outcome not in ("success", "failure") or provider != "Microsoft-Windows-Security-Auditing":
        outcome = None
    return _event(provider, code, computer, number, outcome, data if isinstance(data, dict) else {}, message)


def read(msg: str, raw: str) -> Optional[Fields]:
    """Return the fields of a Windows event, or ``None`` for other messages."""
    if "<Event" in msg[:64] and _XML_START_RE.match(msg):
        return _read_xml(msg)
    for text in (msg, raw):
        if text.startswith("{") and ('"winlog"' in text or '"EventID"' in text):
            return _read_json(text)
    return None


__all__: List[str] = ["read"]
