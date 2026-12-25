"""Validation of CEF extension keys and values against the ArcSight dictionary.

Key metadata — data type, maximum string length, and producer/consumer
scope per key — is loaded from the shared ``dictionary.json`` data file
(see :mod:`syslogcef.dictionary`). Custom keys are permitted by the CEF
standard, so unknown keys produce advisory findings only; type and
length violations are the errors that ``strict`` mode raises on, and
consumer-scope keys in producer output warn without failing.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Tuple

from .dictionary import cef_keys, consumer_keys
from .utils import ip_version, month_abbr_to_int, plain_address

# type tags: str (with max length), int, long, float, port, ip (v4/v6),
# ipv6, mac, ts (MMM dd yyyy HH:mm:ss or epoch milliseconds)
_S = "str"

# Loaded from dictionary.json — the single source of truth shared with
# normalization (aliases) and documented in docs/cef_fields.md.
CEF_KEYS: Dict[str, Tuple[str, int]] = cef_keys()
CONSUMER_KEYS = consumer_keys()

MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")
# MMM dd [yyyy] HH:mm:ss[.SSS] [zzz], the date formats of the CEF standard, as
# lenient on field widths as strptime was. zzz is a name (UTC, CEST) or an
# offset from GMT (GMT+02:00).
CEF_DATETIME_RE = re.compile(
    r"([A-Za-z]{3})\s+(\d{1,2})(?:\s+(\d{4}))?\s+(\d{1,2}):(\d{1,2}):(\d{1,2})"
    r"(?:\.\d{3})?(?:\s+(?:GMT([+-])([01]?\d|2[0-3]):([0-5]\d)|[A-Z]{1,5}))?",
    re.ASCII,
)
# Checks a date that names no year, so that Feb 29 is accepted.
_LEAP_YEAR = 2000


class CEFValidationError(ValueError):
    """Raised in strict mode when an extension value violates the dictionary."""


@dataclass
class Finding:
    key: str
    problem: str
    fatal: bool

    def __str__(self) -> str:
        return f"{self.key}: {self.problem}"


def _is_ip(value: str, version: int | None = None) -> bool:
    found = ip_version(value)
    return found != 0 and (version is None or found == version)


def value_problem(key: str, value: str) -> str | None:
    """Say why *value* does not fit the dictionary's type or length for *key*."""
    kind, maxlen = CEF_KEYS[key]
    if kind == _S:
        if maxlen and len(value) > maxlen:
            return f"string exceeds maximum length {maxlen} ({len(value)} characters)"
        return None
    if kind in ("int", "long"):
        try:
            int(value)
        except ValueError:
            return f"expected an integer, got {value!r}"
        return None
    if kind == "float":
        try:
            float(value)
        except ValueError:
            return f"expected a number, got {value!r}"
        return None
    if kind == "port":
        try:
            port = int(value)
        except ValueError:
            return f"expected a port number, got {value!r}"
        if not 0 <= port <= 65535:
            return f"port {port} outside 0-65535"
        return None
    if kind == "ip":
        if not _is_ip(value):
            return f"expected an IP address, got {value!r}"
        return None
    if kind == "ipv4":
        if not _is_ip(value, 4):
            return f"expected an IPv4 address (use c6a1-c6a4 for IPv6), got {value!r}"
        return None
    if kind == "ipv6":
        if not _is_ip(value, 6):
            return f"expected an IPv6 address, got {value!r}"
        return None
    if kind == "mac":
        if not MAC_RE.match(value):
            return f"expected a MAC address (aa:bb:cc:dd:ee:ff), got {value!r}"
        return None
    if kind == "ts":
        if value.isdigit():
            if 10 <= len(value) <= 19:
                return None  # epoch seconds through nanoseconds
            return f"epoch timestamp has implausible magnitude: {value!r}"
        if _cef_datetime(value) is None:
            return f"expected a CEF date such as 'MMM dd yyyy HH:mm:ss' or epoch milliseconds, got {value!r}"
        return None
    return None


def valid_fields(fields: Mapping[str, str | None]) -> Dict[str, str]:
    """Keep the values that fit their CEF key.

    An address may also be IPv6, for a mapping with ``split_addresses`` to
    move, except in ``dvc``, which has no counterpart. Text beyond the maximum length of its key is cut.
    """
    kept: Dict[str, str] = {}
    for key, value in fields.items():
        if not value:
            continue
        if key in CEF_KEYS:
            kind, max_len = CEF_KEYS[key]
            if kind == _S:
                value = value[:max_len] if max_len else value
            elif kind == "ipv4" and ":" in value and plain_address(value) != value:
                value = plain_address(value) or value
            elif value_problem(key, value) is not None and (kind != "ipv4" or key == "dvc" or not _is_ip(value)):
                continue
        kept[key] = value
    return kept


def _cef_datetime(value: str) -> Optional[datetime]:
    """Read a CEF date in words, in UTC.

    A date without a zone, or with a zone named by letters, which can stand
    for several offsets, is taken as it is.
    """
    # Not strptime("%b ..."): %b follows LC_TIME, so a German locale
    # rejects "Mar"/"May"/"Dec". CEF's MMM is always English.
    match = CEF_DATETIME_RE.fullmatch(value)
    if not match:
        return None
    month, day, year, hour, minute, second, sign, zone_hours, zone_minutes = match.groups()
    try:
        when = datetime(
            int(year or _LEAP_YEAR), month_abbr_to_int(month.title()), int(day),
            int(hour), int(minute), int(second), tzinfo=timezone.utc,
        )
        if sign:
            offset = timedelta(hours=int(zone_hours), minutes=int(zone_minutes))
            when += offset if sign == "-" else -offset
    except (ValueError, OverflowError):
        return None
    return when


def cef_time(value: str) -> Optional[datetime]:
    """Read a CEF timestamp, in UTC: an epoch time or a date in words.

    An epoch time is in milliseconds. Ten digits are seconds, and 16 or 19
    micro- or nanoseconds, as when reading a log. A date without a year gets
    an arbitrary one.
    """
    if not (value.isascii() and value.isdigit()):
        return _cef_datetime(value)
    if len(value) > 19:
        return None
    # Whole numbers: a float would round 23:59:59.999999999 up to the next day.
    per_second = {10: 1, 16: 10**6, 19: 10**9}.get(len(value), 1000)
    seconds, rest = divmod(int(value), per_second)
    try:
        return datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(
            seconds=seconds, microseconds=rest * 10**6 // per_second
        )
    except OverflowError:
        return None


def validate_extensions(extensions: Dict[str, str]) -> List[Finding]:
    """Validate raw (pre-escaping) extension values against the dictionary.

    Returns findings; type/length violations are fatal, unknown keys are
    advisory (the CEF standard allows custom keys).
    """

    findings: List[Finding] = []
    for key, value in extensions.items():
        if key not in CEF_KEYS:
            findings.append(
                Finding(key, "not in the ArcSight dictionary (custom keys are allowed)", fatal=False)
            )
            continue
        if key in CONSUMER_KEYS:
            findings.append(
                Finding(
                    key,
                    "consumer-side key; producers should carry this via a labeled custom field (cs1/cs1Label)",
                    fatal=False,
                )
            )
        problem = value_problem(key, str(value))
        if problem:
            findings.append(Finding(key, problem, fatal=True))
    return findings


__all__ = ["CEF_KEYS", "CONSUMER_KEYS", "CEFValidationError", "Finding", "cef_time", "valid_fields", "validate_extensions", "value_problem"]
