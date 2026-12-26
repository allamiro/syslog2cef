from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

logger = logging.getLogger(__name__)

MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

# The lookbehind lets a key start only at the beginning of a run of key
# characters. It rejects no pair (a match starting later in the run would
# have matched from its beginning too), and without it a long token holding
# no "=" is rescanned from each of its characters, in quadratic time.
KEY_VALUE_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?P<key>[A-Za-z0-9_.-]+)="
    r"(?P<value>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|"
    r"\S+?(?=,\s*[A-Za-z0-9_.-]+=|\s|$))"
)

SEVERITY_WORDS = {
    "emergency": 0, "emerg": 0, "panic": 0,
    "alert": 1,
    "critical": 2, "crit": 2,
    "error": 3, "err": 3,
    "warning": 4, "warn": 4,
    "notice": 5,
    "information": 6, "informational": 6, "info": 6,
    "debug": 7,
}
UTF8_REPLACEMENT_CHAR = "\uFFFD"
_NUL = "\x00"

# A trailing "+HH", "+HHMM", or "+HH:MM" offset, required to follow a
# time-of-day component so a bare "2026-07" is never treated as offset.
_FRACTION_RE = re.compile(r"(?<=:\d{2})[.,](\d{1,32})")
_TZ_OFFSET_RE = re.compile(r"^(.*\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?)([+-]\d{2}):?(\d{2})?$")


def month_abbr_to_int(abbr: str) -> int:
    try:
        return MONTHS[abbr]
    except KeyError as exc:
        raise ValueError(f"Unknown month abbreviation: {abbr!r}") from exc


def convert_pri(pri: Optional[int]) -> tuple[Optional[int], Optional[int]]:
    if pri is None:
        return None, None
    facility = pri // 8
    severity = pri % 8
    return facility, severity


def parse_iso8601(value: str) -> datetime:
    if value is None:
        raise ValueError("Timestamp value is required")
    value = str(value)
    if value.isdigit():
        # Interpret integer epochs by their conventional precision (#87):
        # 10 digits = seconds, 13 = milliseconds, 16 = microseconds,
        # 19 = nanoseconds (truncated to Python's microseconds). Other
        # lengths are ambiguous and rejected rather than silently
        # producing a date decades off (a 13-digit millisecond value
        # previously parsed as microseconds, ~1000x too early).
        digits = len(value)
        number = int(value)
        if digits <= 10:
            return datetime.fromtimestamp(number, tz=timezone.utc)
        if digits == 13:
            seconds, millis = divmod(number, 1_000)
            return datetime.fromtimestamp(seconds, tz=timezone.utc).replace(microsecond=millis * 1000)
        if digits == 16:
            seconds, micros = divmod(number, 1_000_000)
            return datetime.fromtimestamp(seconds, tz=timezone.utc).replace(microsecond=micros)
        if digits == 19:
            seconds, nanos = divmod(number, 1_000_000_000)
            return datetime.fromtimestamp(seconds, tz=timezone.utc).replace(microsecond=nanos // 1000)
        raise ValueError(f"ambiguous epoch precision ({digits} digits): {value!r}")
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    # Python < 3.11 reads a fraction of three or six digits only, and no
    # version keeps more than six.
    fraction = _FRACTION_RE.search(value)
    if fraction:
        value = f"{value[:fraction.start()]}.{fraction.group(1)[:6].ljust(6, '0')}{value[fraction.end():]}"
    # Normalize compact UTC offsets ("+02", "+0200") to "+02:00": macOS
    # install.log stamps hour-only offsets, and Python < 3.11
    # fromisoformat only accepts the colon form.
    offset_match = _TZ_OFFSET_RE.match(value)
    if offset_match:
        head, hours, minutes = offset_match.groups()
        value = f"{head}{hours}:{minutes or '00'}"
    try:
        return datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO8601 timestamp: {value!r}") from exc


# How far ahead of "now" a yearless timestamp may sit and still count as
# the current occurrence: covers senders in timezones ahead of UTC (up to
# +14h, since yearless local times are read as UTC) plus modest clock skew.
YEARLESS_FUTURE_TOLERANCE = timedelta(days=1)


def latest_past_occurrence(
    build: Callable[[int], Optional[datetime]], now: datetime
) -> Optional[datetime]:
    """Pick the year for a timestamp that carries none.

    ``build(year)`` returns the timestamp in that year, or ``None`` when the
    date does not exist then (Feb 29). Logs describe events that already
    happened, so the answer is the most recent occurrence no later than
    ``now`` plus :data:`YEARLESS_FUTURE_TOLERANCE`. Next year only wins at
    the year boundary (a Jan 1 00:00:05 line received at Dec 31 23:59:58).
    Leap days recur at most eight years apart, which bounds the search.
    """

    for year in range(now.year + 1, now.year - 9, -1):
        candidate = build(year)
        if candidate is not None and candidate - now <= YEARLESS_FUTURE_TOLERANCE:
            return candidate
    return None


# UTC offsets in minutes for zone abbreviations that name a single offset.
# Ambiguous abbreviations are deliberately absent and resolve to nothing:
# CST (US Central or China), IST (India, Israel or Ireland), BST (British
# Summer or Bangladesh), AST (Atlantic or Arabia).
_TZ_ABBREVIATION_MINUTES = {
    "UTC": 0, "GMT": 0, "WET": 0, "WEST": 60,
    "CET": 60, "CEST": 120, "EET": 120, "EEST": 180, "MSK": 180,
    "EST": -300, "EDT": -240, "CDT": -300, "MST": -420, "MDT": -360,
    "PST": -480, "PDT": -420, "AKST": -540, "AKDT": -480, "HST": -600,
    "JST": 540, "KST": 540, "AWST": 480, "ACST": 570, "ACDT": 630,
    "AEST": 600, "AEDT": 660, "NZST": 720, "NZDT": 780,
}
_TZ_NUMERIC_RE = re.compile(r"([+-])(\d{2}):?(\d{2})")


def timezone_from_designator(text: Optional[str]) -> Optional[timezone]:
    """Resolve "+HH:MM", "+HHMM" or an unambiguous abbreviation ("CEST").

    Returns ``None`` for anything else, including out-of-range numeric
    offsets: timedelta would silently normalize "+00:99" to +01:39.
    """

    if not text:
        return None
    match = _TZ_NUMERIC_RE.fullmatch(text)
    if match:
        hours, minutes = int(match.group(2)), int(match.group(3))
        if hours > 23 or minutes > 59:
            return None
        sign = 1 if match.group(1) == "+" else -1
        return timezone(sign * timedelta(hours=hours, minutes=minutes))
    minutes = _TZ_ABBREVIATION_MINUTES.get(text.upper())
    if minutes is None:
        return None
    return timezone(timedelta(minutes=minutes))


def ensure_tzaware(ts: Optional[datetime]) -> Optional[datetime]:
    if ts is None:
        return None
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts


def _json_integer(digits: str) -> Any:
    # Converting a number takes quadratic time in its length, which Python
    # versions without the integer digit limit do not refuse.
    return int(digits) if len(digits) <= 64 else digits


_JSON_DECODER = json.JSONDecoder(parse_int=_json_integer)


def record_in_list(text: str) -> str:
    """Drop the comma after a record of a JSON list with one record per line."""
    end = text.rstrip()
    return end[:-1] if end.endswith("},") and text[:1] == "{" else text


_last_json: Tuple[Optional[str], Any] = (None, None)


def load_json(text: str) -> Any:
    """Parse JSON from an untrusted line; anything unusable is a ``ValueError``.

    Several readers look at the same line in turn, so the last result is
    kept. Treat it as read-only.
    """
    global _last_json
    last_text, last_data = _last_json
    if text == last_text:
        return last_data
    try:
        data = _JSON_DECODER.decode(record_in_list(text))
    except RecursionError:
        raise ValueError("JSON is nested too deeply") from None
    _last_json = (text, data)
    return data


_REPEATED_RE = re.compile(r"message repeated \d{1,9} times: \[ ?(?P<inner>.*)\]\s*$", re.DOTALL)


def without_repeat(msg: str) -> str:
    """The message in ``message repeated 2 times: [ ... ]``, as rsyslog shortens repeats."""
    match = _REPEATED_RE.match(msg) if msg.startswith("message repeated ") else None
    return match.group("inner") if match else msg


_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def encodable(text: str) -> str:
    """Replace what cannot be written as UTF-8.

    A JSON log may hold half of a character, as in ``"bob\\ud800"``. Python
    accepts it in a string and fails when that string is written or sent.
    """
    return text if text.isascii() else _SURROGATE_RE.sub(UTF8_REPLACEMENT_CHAR, text)


def sanitize_message(msg: str) -> str:
    return msg.encode("utf-8", "replace").decode("utf-8").replace("\u0000", UTF8_REPLACEMENT_CHAR)


def parse_key_value_pairs(msg: str) -> Dict[str, str]:
    pairs: Dict[str, str] = {}
    for match in KEY_VALUE_RE.finditer(msg):
        key = match.group("key")
        value = match.group("value")
        if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
            quote = value[0]
            value = value[1:-1]
            # Decode only escapes meaningful to the surrounding quote.
            # Sequences such as \n and Windows path separators remain
            # literal instead of being unexpectedly transformed.
            value = re.sub(rf"\\([{re.escape(quote)}\\])", r"\1", value)
        pairs[key] = value
    return pairs


def severity_from_word(word: str) -> Optional[int]:
    return SEVERITY_WORDS.get(word.strip().lower())


def guess_hostname() -> str:
    try:
        return socket.gethostname()
    except Exception:
        return "localhost"


def ip_version(value: str) -> int:
    """4 or 6 for an IP address, 0 for other text."""
    # An address is short; longer text is not worth a place in the cache.
    return _ip_version(value) if len(value) <= 64 else _ip_version.__wrapped__(value)


# Cached: an address is looked at several times on its way to the record, and
# comes back in the messages that follow.
@lru_cache(maxsize=4096)
def _ip_version(value: str) -> int:
    try:
        return ipaddress.ip_address(value).version
    except ValueError:
        return 0


def plain_address(address: Optional[str]) -> Optional[str]:
    """Undo ``::ffff:192.0.2.1``, how a dual-stack socket shows IPv4, in any spelling."""
    if address and ":" in address and "ffff:" in address.lower() and ip_version(address) == 6:
        mapped = ipaddress.IPv6Address(address).ipv4_mapped
        return str(mapped) if mapped else address
    return address


def is_ip(value: str) -> bool:
    return ip_version(value) != 0


def split_endpoint(text: str) -> Tuple[Optional[str], Optional[str]]:
    """Split ``192.0.2.1:80``, ``[2001:db8::1]:80``, ``2001:db8::1#80`` or an address alone."""
    text = text.strip()
    if is_ip(text.strip("[]")):
        return plain_address(text.strip("[]")), None
    host, _, port = text.rpartition("#" if "#" in text else ":")
    host = host.strip("[]")
    return (plain_address(host), port) if port.isdigit() and is_ip(host) else (None, None)


@dataclass
class JournalJSONMapping:
    data: Mapping[str, Any]

    def to_structured_data(self) -> Dict[str, Any]:
        sd: Dict[str, Any] = {}
        for key, value in self.data.items():
            if key.startswith("_") or key.startswith("__"):
                continue
            if isinstance(value, (str, int, float)):
                sd[f"journald.{key}"] = str(value)
        return sd


def flatten_dict(prefix: str, data: Mapping[str, Any]) -> Dict[str, Any]:
    flat: Dict[str, Any] = {}
    for key, value in data.items():
        if isinstance(value, Mapping):
            flat.update(flatten_dict(f"{prefix}{key}.", value))
        else:
            flat[f"{prefix}{key}"] = value
    return flat


def cef_escape(value: str) -> str:
    """Escape an extension value. A pipe has a meaning in the header only."""
    # Strip NUL here, not only in msg: the raw event reaches cs1
    # unsanitized, and an embedded NUL truncates or confuses downstream
    # CEF consumers that treat records as C strings.
    return (
        value.replace(_NUL, UTF8_REPLACEMENT_CHAR)
        .replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
    )


def cef_escape_header(value: str) -> str:
    return (
        value.replace(_NUL, UTF8_REPLACEMENT_CHAR)
        .replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", " ")
        .replace("\n", " ")
    )
