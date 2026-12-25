"""Adaptive pattern detection for lines no known parser matches.

When every dedicated parser fails, this module analyzes the line: it
locates a timestamp using a library of datetime shapes, identifies a
plausible host token, and synthesizes a compiled regex for that line
layout. The synthesized pattern is cached by the line's shape signature,
so subsequent lines with the same layout parse with a single regex match
instead of a fresh analysis. Events parsed this way report
``source_hint="adaptive"``.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Callable, Dict, Optional, Pattern, Tuple

from .utils import convert_pri, is_ip, month_abbr_to_int, parse_iso8601, sanitize_message

PRI_RE = re.compile(r"^<(\d{1,3})>")

# Each entry: (name, regex source, converter(match, now) -> datetime)
def _iso(match: "re.Match[str]", now: Optional[datetime]) -> datetime:
    return parse_iso8601(match.group(0).replace(" ", "T", 1) if "T" not in match.group(0) else match.group(0))


def _epoch(match: "re.Match[str]", now: Optional[datetime]) -> datetime:
    seconds, _, fraction = match.group(0).partition(".")
    # "1798107072.899", as Squid and other programs write it.
    return parse_iso8601(seconds + fraction.ljust(9, "0") if fraction else seconds)


def _mon_day(match: "re.Match[str]", now: Optional[datetime]) -> datetime:
    month = month_abbr_to_int(match.group("month"))
    day = int(match.group("day"))
    if match.groupdict().get("year"):
        hour, minute, second = map(int, match.group("hms").split(":"))
        return datetime(int(match.group("year")), month, day, hour, minute, second, tzinfo=timezone.utc)
    # No year: use the same rollover inference as the dedicated parsers so a
    # December event parsed in January lands in the previous year.
    from .parsers import _infer_timestamp

    return _infer_timestamp(month, day, match.group("hms"), now=now)


def _ymd_slash(match: "re.Match[str]", now: Optional[datetime]) -> datetime:
    y, m, d = int(match.group("y")), int(match.group("m")), int(match.group("d"))
    hour, minute, second = map(int, match.group("hms").split(":"))
    return datetime(y, m, d, hour, minute, second, tzinfo=timezone.utc)


def _dmy_dash(match: "re.Match[str]", now: Optional[datetime]) -> datetime:
    d = int(match.group("d"))
    month = month_abbr_to_int(match.group("month").title())
    y = int(match.group("y"))
    hour, minute, second = map(int, match.group("hms").split(":"))
    return datetime(y, month, d, hour, minute, second, tzinfo=timezone.utc)


TIMESTAMP_LIB: Tuple[Tuple[str, str, Callable], ...] = (
    ("iso", r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}(?::?\d{2})?)?", _iso),
    ("mon_day_year", r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<year>\d{4})\s+(?P<hms>\d{2}:\d{2}:\d{2})(?:\.\d+)?", _mon_day),
    ("mon_day", r"(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})(?:\.\d+)?", _mon_day),
    ("ymd_slash", r"(?P<y>\d{4})/(?P<m>\d{2})/(?P<d>\d{2})[ T](?P<hms>\d{2}:\d{2}:\d{2})", _ymd_slash),
    ("dmy_dash", r"(?P<d>\d{1,2})-(?P<month>[A-Za-z]{3})-(?P<y>\d{4})\s+(?P<hms>\d{2}:\d{2}:\d{2})", _dmy_dash),
    # 10/13/16/19 digits = seconds/ms/us/ns, matching parse_iso8601's
    # precision dispatch (a bare 10-digit run only, then the optional
    # ms/us/ns extensions), so adaptively-parsed epochs get the same
    # correct scaling as the built-in parsers. Seconds may have a fraction.
    ("epoch", r"\b1\d{9}(?:\.\d{1,9}|\d{3}|\d{6}|\d{9})?\b", _epoch),
)

# Not a hostname: the "Z" left of "...+00:00Z" and the one-letter levels of
# MongoDB, a fraction after a comma ("34,820Z"), and an Exim message ID.
_NOT_HOST_RE = re.compile(r"[ZIWEFD]|\d{3,9}Z|[0-9A-Za-z]{6}-[0-9A-Za-z]{6,11}-[0-9A-Za-z]{2,4}")

HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_SKIP_HOST_TOKENS = {
    "alert", "crit", "critical", "debug", "emerg", "emergency", "err",
    "error", "info", "information", "informational", "kernel", "notice",
    "panic", "warn", "warning",
    # Common named timezone remnants. The timestamp shapes deliberately do
    # not pretend to resolve named zones, but these must not become hosts.
    # Abbreviations that double as ordinary English words (WEST, CAT, EAT,
    # ART) are deliberately excluded: rejecting them would drop genuine
    # short hostnames, which is the worse failure of the two.
    "utc", "gmt", "cet", "cest", "eet", "eest", "est", "edt", "cst",
    "cdt", "mst", "mdt", "pst", "pdt", "bst", "ist", "idt", "jst",
    "kst", "aest", "aedt", "acst", "acdt", "awst", "nzst", "nzdt",
    "msk", "hst", "akst", "akdt", "sast", "brt", "clt",
}

# Syslog-style program tag following the host: "app:", "app[pid]:".
TAG_RE = re.compile(r"^(?P<app>[\w\-/\.]+)(?:\[(?P<pid>[^\]]+)\])?:$")
# The same shape as a regex fragment for synthesized patterns.
_TAG_SRC = r"(?:(?P<adaptive_app>[\w\-/\.]+)(?:\[(?P<adaptive_pid>[^\]]+)\])?:\s+)?"


def _valid_host(candidate: Optional[str]) -> bool:
    if not candidate or "=" in candidate or _NOT_HOST_RE.fullmatch(candidate) or candidate.lower() in _SKIP_HOST_TOKENS:
        return False
    # Adaptive layouts sometimes use a literal IP in the hostname slot.
    # Check it before rejecting all-numeric tokens.
    if is_ip(candidate):
        return True
    return bool(HOST_RE.fullmatch(candidate) and not candidate.isdigit())


def _normalize_host_token(token: str) -> str:
    """Strip trailing layout delimiters from a host token.

    A token that is already a valid address is returned untouched: a
    compressed IPv6 literal may legitimately end in "::" ("2001:db8::",
    "fe80::"), and stripping that would silently corrupt the host. Anything
    else has its whole trailing ":," run removed, so multi-character layout
    delimiters ("host::", "host:,") work as the analysis path always did.
    """
    if is_ip(token):
        return token
    # A layout delimiter may follow a compressed literal that itself ends in
    # "::" ("2001:db8::,"), where neither the whole token nor a full strip
    # yields the address. Remove one trailing separator at a time and keep
    # the first candidate that parses, falling back to the fully stripped
    # token for ordinary hostnames ("host::", "host:,").
    candidate = token
    while candidate and candidate[-1] in ":,":
        candidate = candidate[:-1]
        if is_ip(candidate):
            return candidate
    return candidate


_CACHE: Dict[str, Tuple[Pattern[str], str, Callable]] = {}
_CACHE_MAX = 256


def _signature(line: str) -> str:
    """Reduce a line to a layout signature: token classes of the prefix.

    Only the first few tokens participate — the layout (timestamp + host)
    lives there, while later tokens are free-form message words that must
    not fragment the cache.
    """
    tokens = line[:96].split()[:4]
    classes = []
    for token in tokens:
        cls = re.sub(r"[A-Za-z]+", "A", token)
        cls = re.sub(r"\d+", "9", cls)
        classes.append(cls)
    return " ".join(classes)


def clear_cache() -> None:
    _CACHE.clear()


def cache_size() -> int:
    return len(_CACHE)


def _build_event(line, pri, ts, host, msg, app=None, pid=None, ts_orig=""):
    from .parsers import ParsedEvent

    facility, severity = convert_pri(pri)
    return ParsedEvent(
        pri=pri,
        facility=facility,
        severity=severity,
        ts=ts,
        ts_orig=ts_orig,
        host=host,
        app=app,
        pid=pid,
        msgid=None,
        sd={},
        msg=sanitize_message(msg),
        raw=line,
        source_hint="adaptive",
    )


# "pc1,192.0.2.1,Blocked,Begin: 2026-12-24 10:11:12": a time among the values
# of a list, not the time of a header.
_LABELLED_RE = re.compile(r",[A-Za-z ]{1,32}: $")


def adaptive_parse(line: str, *, now: Optional[datetime] = None):
    """Parse an unknown-format line, learning its layout on first sight."""

    raw = line
    pri = None
    pri_match = PRI_RE.match(line)
    if pri_match:
        pri = int(pri_match.group(1))
        line = line[pri_match.end():]

    sig = _signature(line)
    cached = _CACHE.get(sig)
    if cached is not None:
        pattern, _name, conv = cached
        match = pattern.match(line)
        if match is not None:
            try:
                ts = conv(pattern_ts_match(pattern, match), now)
            except (ValueError, KeyError):
                ts = None
            gd = match.groupdict()
            ts_orig = match.group("adaptive_ts")
            host_token = gd.get("adaptive_host_token")
            host = _normalize_host_token(host_token) if host_token else None
            app = gd.get("adaptive_app")
            pid = gd.get("adaptive_pid")
            msg = gd.get("adaptive_msg")
            msg = line if msg is None else msg
            # The shape signature reduces all words to the same class, so a
            # cached host slot may capture a non-host token; revalidate.
            if host_token is not None and not _valid_host(host):
                tag = f"{app}[{pid}]: " if app and pid else (f"{app}: " if app else "")
                msg = f"{host_token} {tag}{msg}".strip()
                host = app = pid = None
            return _build_event(
                raw, pri, ts, host, msg, app=app, pid=pid, ts_orig=ts_orig
            )

    # Analysis pass: find the earliest timestamp in the line head.
    best = None
    for name, src, conv in TIMESTAMP_LIB:
        match = re.compile(src).search(line[:96])
        if match and (best is None or match.start() < best[0].start()):
            best = (match, name, src, conv)
    if best is None:
        return None
    ts_match, name, src, conv = best
    if _LABELLED_RE.search(line[:ts_match.start()]):
        return None
    try:
        ts = conv(ts_match, now)
    except (ValueError, KeyError):
        return None

    # Host candidate: the first plausible token after the timestamp that is
    # not a key=value pair or severity word. A leading timezone remnant the
    # timestamp library could not consume (a lone "+02"/"CEST") must not be
    # mistaken for the host — such tokens fail _valid_host and stay in msg.
    rest = line[ts_match.end():].lstrip(" :,\t")
    host = None
    app = None
    pid = None
    msg = rest
    tokens = rest.split(None, 1)
    if tokens:
        candidate = _normalize_host_token(tokens[0])
        if _valid_host(candidate):
            host = candidate
            msg = tokens[1] if len(tokens) > 1 else ""
            # Program tag after the host ("app:" / "app[pid]:"): split it
            # off so it maps to the CEF process field instead of polluting
            # the message.
            tag_tokens = msg.split(None, 1)
            if tag_tokens:
                tag_match = TAG_RE.match(tag_tokens[0])
                if tag_match:
                    app = tag_match.group("app")
                    pid = tag_match.group("pid")
                    msg = tag_tokens[1] if len(tag_tokens) > 1 else ""

    # Synthesize and cache a pattern for this layout.
    prefix = line[: ts_match.start()]
    parts = [re.escape(prefix), f"(?P<adaptive_ts>{src})", r"[\s:,]*"]
    if host is not None:
        # Capture the complete token. Normalizing punctuation after the
        # match keeps first-sight and cached results identical and avoids
        # treating the final colon of an IPv6 address as a separator.
        parts.append(r"(?P<adaptive_host_token>\S+)(?:\s+|$)")
        parts.append(_TAG_SRC)
    parts.append(r"(?P<adaptive_msg>.*)$")
    try:
        pattern = re.compile("".join(parts))
    except re.error:
        pattern = None
    # A hostless pattern is not stable enough to reuse: severity/timezone
    # words and plain alphabetic hostnames collapse to the same signature.
    # Caching it would suppress a valid host on a later line of that shape.
    if host is not None and pattern is not None and pattern.match(line):
        if len(_CACHE) >= _CACHE_MAX:
            _CACHE.pop(next(iter(_CACHE)))
        _CACHE[sig] = (pattern, name, conv)

    return _build_event(
        raw, pri, ts, host, msg, app=app, pid=pid, ts_orig=ts_match.group(0)
    )


def pattern_ts_match(pattern: Pattern[str], match: "re.Match[str]"):
    """Re-match the timestamp portion so converters see their own groups."""
    ts_text = match.group("adaptive_ts")
    for _name, src, _conv in TIMESTAMP_LIB:
        m = re.compile(src).fullmatch(ts_text)
        if m:
            return m
    raise ValueError(f"cached timestamp no longer matches: {ts_text!r}")


__all__ = ["adaptive_parse", "cache_size", "clear_cache"]
