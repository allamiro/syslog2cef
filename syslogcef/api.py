from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Optional, Tuple

from . import custom
from .parsers import ParsedEvent, ParserError, autodetect_and_parse
from .linux import is_login_program
from .normalizer import NormalizedEvent, device_code, normalize, opens_with_pair, opens_with_product
from .utils import sanitize_message, without_repeat
from .mappings import BUNDLED, CISCO_ASA, CISCO_IOS, F5, FORTINET, LINUX, SOPHOS, VMWARE
from .cef import HEADER_KEYS, CEFEvent, build_cef

logger = logging.getLogger(__name__)

_EXTENSION_KEY_RE = re.compile(r"^[A-Za-z0-9_.]+$")

# What may follow a mapping key in ``template % fields``: flags, width,
# precision, length modifier, conversion. A width/precision of "*" is
# deliberately excluded because it consumes a positional argument a mapping
# cannot supply. A bare "." precision is legal Python (it means zero).
_FORMAT_TAIL_RE = re.compile(r"[#0\- +]*\d*(?:\.\d*)?[hlL]?[diouxXeEfFgGcrsa]")


def _scan_format_key(template: str, start: int) -> int:
    """Return the index just past a mapping key's closing paren, or -1.

    Mirrors CPython's own scan, which counts nesting rather than stopping at
    the first ")": "%((a))s" is a valid reference to the key "(a)", while
    "%(a(b)s" is an incomplete key that raises at render time.
    """
    depth = 1
    for index in range(start, len(template)):
        if template[index] == "(":
            depth += 1
        elif template[index] == ")":
            depth -= 1
            if depth == 0:
                return index + 1
    return -1


def _validate_template(template: str, where: str, what: str) -> None:
    """Reject a template that cannot render, before any record is produced.

    ``MappingResolver._format`` swallows a rendering failure and returns "",
    which silently falls a header back to its default or drops an extension.
    A malformed template is a configuration error, so surface it eagerly.
    """

    def fail(problem: str) -> None:
        raise ValueError(f"{where}: {what} template {template!r} {problem}")

    position = 0
    while True:
        start = template.find("%", position)
        if start == -1:
            return
        cursor = start + 1
        if cursor < len(template) and template[cursor] == "%":
            position = cursor + 1
            continue
        if cursor >= len(template) or template[cursor] != "(":
            fail(
                f"has an invalid format specifier at index {start} "
                "(use '%%' for a literal percent)"
            )
        key_end = _scan_format_key(template, cursor + 1)
        if key_end == -1:
            fail(f"has an incomplete format key at index {start}")
        if key_end - 1 == cursor + 1:
            fail(f"has an empty format key at index {start}")
        tail = _FORMAT_TAIL_RE.match(template, key_end)
        if tail is None:
            fail(f"has an invalid conversion at index {key_end}")
        position = tail.end()


@dataclass
class ParseResult:
    """Container returned by :func:`parse_syslog`.

    The ``raw`` attribute always contains the original syslog line.
    """

    event: NormalizedEvent
    raw: str


def parse_syslog(
    line: str,
    *,
    mode: Optional[str] = None,
    now: Optional[datetime] = None,
) -> ParsedEvent:
    """Parse a raw syslog line.

    Parameters
    ----------
    line:
        Raw syslog string.
    mode:
        Optional parser mode. When ``None`` the parser auto-detects RFC3164,
        RFC5424, rsyslog formats and journalctl exports.
    now:
        Optional datetime used when inferring missing year information.
    """


    parsed = autodetect_and_parse(line, mode=mode, now=now)
    # Message-level patterns refine whatever parsed the line (built-in,
    # line pattern, adaptive, or a forced --mode).
    return custom.apply_msg_patterns(parsed)


def _parse_envelope(line: str, *, mode: Optional[str], now: Optional[datetime]) -> ParsedEvent:
    """Parse a line without applying msg patterns.

    ``StreamConverter`` completes continuation lines (inherited app, host,
    stripped message) before choosing a msg pattern, so that the choice
    sees the final event exactly once.
    """
    return autodetect_and_parse(line, mode=mode, now=now)


# What ``StreamConverter(on_parse_error=...)`` accepts.
_PARSE_ERROR_POLICIES = ("raise", "raw")

# Longest excerpt of a rejected line quoted in a log record.
_REJECTED_EXCERPT_LEN = 200


def _raw_event(line: str) -> ParsedEvent:
    """Return *line* as a raw-message event with no parsed header fields.

    Used when a forced parser rejects a line that must still be converted:
    PRI, timestamp and host are left unset, the whole line becomes the
    message, and ``source_hint`` is "unknown" so ``--stats`` counts it as
    unmatched. Mapping selection and defaults then apply as for any event.
    """
    return ParsedEvent(
        pri=None,
        facility=None,
        severity=None,
        ts=None,
        ts_orig="",
        host=None,
        app=None,
        pid=None,
        msgid=None,
        sd={},
        msg=sanitize_message(line),
        raw=line,
        source_hint="unknown",
    )


def _log_rejected_line(mode: Optional[str], line: str, *, first: bool) -> None:
    """Log a line the forced parser *mode* rejected and that was kept raw.

    The first rejection is a warning; later ones are DEBUG, so a stream of
    malformed input cannot flood the log. The excerpt is cut to
    ``_REJECTED_EXCERPT_LEN`` characters and quoted with ``repr`` so control
    characters in hostile input cannot forge log lines.
    """
    excerpt = line[:_REJECTED_EXCERPT_LEN]
    if len(line) > _REJECTED_EXCERPT_LEN:
        excerpt += "..."
    if first:
        logger.warning(
            "forced parser '%s' rejected a line; converted it as a raw-message "
            "event (further rejected lines are logged at DEBUG): %r",
            mode,
            excerpt,
        )
    else:
        logger.debug(
            "forced parser '%s' rejected a line; converted it as a raw-message event: %r",
            mode,
            excerpt,
        )


def _convert_forced_fallback(
    line: str,
    *,
    mode: Optional[str],
    mapping: Mapping[str, Any] | Path | str | None,
    now: Optional[datetime],
    validate: bool,
    strict: bool,
) -> Tuple[str, bool]:
    """Like :func:`convert_line`, but keep a rejected line as a raw event.

    Returns ``(cef, rejected)``. The ``--multiprocess`` workers use this so a
    line the forced parser rejects is converted the same way
    ``StreamConverter(on_parse_error="raw")`` converts it; the caller does
    the logging, so the first-line warning is not repeated per worker.
    """

    rejected = False
    try:
        parsed = _parse_envelope(line, mode=mode, now=now)
    except ParserError:
        parsed = _raw_event(line)
        rejected = True
    custom.apply_msg_patterns(parsed)
    normalized = normalize_event(parsed)
    return to_cef(normalized, mapping, validate=validate, strict=strict), rejected


def normalize_event(event: ParsedEvent | NormalizedEvent) -> NormalizedEvent:
    """Normalize parsed syslog data.

    The normalizer enriches the event with structured fields, sanitised
    messages and derived metadata that the CEF renderer relies on.
    """

    if isinstance(event, NormalizedEvent):
        return event
    return normalize(event)


class _ValidatedMapping(dict):
    """A mapping that has already passed structural validation.

    ``to_cef`` loads its mapping per event, so a long stream would otherwise
    re-run template and severity-map validation for every record. Callers
    that convert many events (``StreamConverter``, the CLI) validate once and
    pass the result back in; this marker lets the second load short-circuit.
    """


def _load_mapping(mapping: Mapping[str, Any] | Path | str | None) -> Mapping[str, Any]:
    if mapping is None:
        return {}
    if isinstance(mapping, _ValidatedMapping):
        return mapping
    if isinstance(mapping, Mapping):
        data = mapping
        where = "mapping"
    else:
        path = Path(mapping)
        with path.open("r", encoding="utf-8") as fp:
            data = json.load(fp)
        where = str(path)
    # Structural validation with clear messages: a top-level array would
    # otherwise TypeError deep inside the renderer, and a wrong-shaped
    # extensions/severity_map would fail per event instead of up front.
    if not isinstance(data, Mapping):
        raise ValueError(f"{where}: mapping must be a JSON object")
    for key in ("extensions", "severity_map"):
        if key in data and not isinstance(data[key], Mapping):
            raise ValueError(f"{where}: '{key}' must be an object")
    if not isinstance(data.get("split_addresses", False), bool):
        raise ValueError(f"{where}: 'split_addresses' must be true or false")
    for key in HEADER_KEYS:
        if key in data:
            if not isinstance(data[key], str):
                raise ValueError(f"{where}: '{key}' must be a string")
            _validate_template(data[key], where, f"header {key!r}")
    for key, template in data.get("extensions", {}).items():
        if not isinstance(key, str) or not _EXTENSION_KEY_RE.fullmatch(key):
            raise ValueError(f"{where}: invalid extension key {key!r}")
        if not isinstance(template, str):
            raise ValueError(
                f"{where}: extension template for {key!r} must be a string"
            )
        _validate_template(template, where, f"extension {key!r}")
    for source, target in data.get("severity_map", {}).items():
        source_text, target_text = str(source), str(target)
        if not (
            source_text.isascii() and source_text.isdigit()
            and len(source_text) == 1
            and 0 <= int(source_text) <= 7
        ):
            raise ValueError(
                f"{where}: severity_map key {source!r} must be an integer from 0 to 7"
            )
        if not (
            target_text.isascii() and target_text.isdigit()
            and len(target_text) <= 2
            and 0 <= int(target_text) <= 10
        ):
            raise ValueError(
                f"{where}: severity_map value {target!r} must be an integer from 0 to 10"
            )
    return _ValidatedMapping(data)


def to_cef(
    event: NormalizedEvent,
    mapping: Mapping[str, Any] | Path | str | None = None,
    *,
    validate: bool = False,
    strict: bool = False,
) -> str:
    """Convert a normalized event into a CEF string.

    With ``validate=True``, extension values are checked against the
    ArcSight dictionary and violations logged as warnings; ``strict=True``
    additionally raises :class:`syslogcef.validation.CEFValidationError`
    on type or length violations.
    """

    if mapping is None:
        # A mapping declared by the matching pattern beats the heuristic;
        # an explicit mapping (--mapping) always wins over both.

        pattern_mapping = custom.mapping_for(event)
        if pattern_mapping is not None:
            mapping_data = pattern_mapping[1]
        else:
            mapping_data = _guess_mapping(event)
    else:
        mapping_data = _load_mapping(mapping)
    cef_event = build_cef(event, mapping_data, validate=validate, strict=strict)
    return cef_event.render()


def convert_line(
    line: str,
    *,
    mode: Optional[str] = None,
    mapping: Mapping[str, Any] | Path | str | None = None,
    now: Optional[datetime] = None,
    validate: bool = False,
    strict: bool = False,
) -> str:
    """Full pipeline that parses, normalizes and converts a syslog line."""

    parsed = parse_syslog(line, mode=mode, now=now)
    normalized = normalize_event(parsed)

    return to_cef(normalized, mapping, validate=validate, strict=strict)


class StreamConverter:
    """Stateful converter for an ordered stream of syslog lines.

    Multi-line records (macOS install.log, wrapped plist/JSON payloads in
    Apple system logs, Java stack traces) continue onto lines that begin
    with whitespace and carry no syslog header of their own. Converted in
    isolation such a line gets no timestamp and the local machine's
    hostname — inside a container that is the container ID, not the host
    that produced the log. Here a whitespace-indented line instead
    inherits host, app, pid, PRI, and timestamp from the most recent
    fully-parsed event and is tagged ``source_hint="continuation"``. One
    CEF record is still emitted per input line.

    Context is tracked per ``source`` (e.g. one entry per input file), so
    interleaved streams — several files tailed at once — never inherit
    another file's host or timestamp. Callers with a single stream can
    ignore the parameter.

    ``on_parse_error`` decides what happens when a forced ``mode`` rejects
    a line that is not a continuation: "raise" (the default) propagates the
    :class:`~syslogcef.parsers.ParserError`; "raw" converts the line as a
    raw-message event (no PRI, timestamp or host; the whole line is the
    message) and logs a warning for the first such line, DEBUG for the
    rest. Auto-detection never rejects a line, so it only matters with
    ``mode``.
    """

    def __init__(
        self,
        *,
        mode: Optional[str] = None,
        mapping: Mapping[str, Any] | Path | str | None = None,
        validate: bool = False,
        strict: bool = False,
        on_parse_error: str = "raise",
    ) -> None:
        if on_parse_error not in _PARSE_ERROR_POLICIES:
            raise ValueError(
                f"on_parse_error must be 'raise' or 'raw', not {on_parse_error!r}"
            )
        self.mode = mode
        self.on_parse_error = on_parse_error
        self._rejected_lines = 0
        # Validate the mapping once here rather than per converted line, and
        # surface a malformed mapping before any record is emitted.
        self.mapping = None if mapping is None else _load_mapping(mapping)
        self.validate = validate
        self.strict = strict
        self._contexts: dict[str, ParsedEvent] = {}

    def convert(self, line: str, *, now: Optional[datetime] = None, source: str = "") -> str:
        return self.convert_event(line, now=now, source=source)[0]

    def convert_event(
        self, line: str, *, now: Optional[datetime] = None, source: str = ""
    ) -> Tuple[str, NormalizedEvent]:
        """Like :meth:`convert`, but also return the normalized event."""
        ctx = self._contexts.get(source)
        is_continuation = line[:1] in ("\t", " ") and ctx is not None
        try:
            parsed = _parse_envelope(line, mode=self.mode, now=now)
        except ParserError:
            if is_continuation:
                # A forced --mode rejects headerless continuation lines; a
                # continuation with context must inherit, not abort the run.
                parsed = _raw_event(line)
            elif self.on_parse_error == "raw":
                self._rejected_lines += 1
                _log_rejected_line(self.mode, line, first=self._rejected_lines == 1)
                parsed = _raw_event(line)
            else:
                raise
        if is_continuation:
            parsed.host = ctx.host
            parsed.app = parsed.app or ctx.app
            parsed.pid = parsed.pid or ctx.pid
            if parsed.ts is None:
                parsed.ts = ctx.ts
            if parsed.pri is None:
                parsed.pri = ctx.pri
                parsed.facility = ctx.facility
                parsed.severity = ctx.severity
            parsed.msg = parsed.msg.lstrip()
            parsed.source_hint = "continuation"
        elif parsed.host is not None and parsed.source_hint != "unknown":
            # Only a line whose host was actually parsed (not the
            # guessed fallback) may become continuation context.
            self._contexts[source] = parsed
        # Choose the msg pattern only now, once the event is complete: a
        # continuation line has inherited its app and lost its indentation,
        # so app-filtered patterns are judged in load order against the
        # same event a non-continuation line would present.

        custom.apply_msg_patterns(parsed)
        normalized = normalize_event(parsed)
        cef = to_cef(normalized, self.mapping, validate=self.validate, strict=self.strict)
        return cef, normalized


# A log ID alone is not enough: other products number their logs too.
_FORTINET_KEYS = frozenset({"devid", "devname", "type", "subtype", "vd"})
_SOPHOS_KEYS = frozenset({"device", "device_name", "log_type", "log_component", "log_subtype"})
# The first letters of the serial number of devices that write "log_id=".
_FORTINET_PRODUCTS = {"FG": "FortiGate", "FW": "FortiGate", "FV": "FortiWeb", "FE": "FortiMail", "FM": "FortiManager"}

# The product name, but not a visit to vmware.com seen by somebody's proxy
# or name server, nor a file called vmware-something.
_BIG_IP_RE = re.compile(r"BIG-IP\b", re.IGNORECASE)
_VMWARE_RE = re.compile(r"(?<![\w.-])VMware(?![\w-]|\.com\b)|\bcom\.vmware\.|\bESXi\b", re.IGNORECASE)


def _names(app: str, word: str) -> bool:
    """Whether the program name has *word* as a word: "IOS" is not in NETBIOSD."""
    return word in app and re.search(rf"(?<![A-Z]){word}(?![A-Z])", app) is not None


def _guess_mapping(event: NormalizedEvent) -> Mapping[str, Any]:
    if event.record_mapping is not None:
        return event.record_mapping
    if event.vendor == "juniper_srx" and event.msgid and not (event.app or "").startswith("RT_"):
        # What the other programs of Junos write is not about a firewall.
        return {**BUNDLED[event.vendor], "deviceProduct": "Junos", "eventClassId": "junos.%(event_code)s"}
    if event.vendor is not None:
        return BUNDLED[event.vendor]
    if is_login_program(event.app):
        return LINUX
    if event.msg.startswith("message repeated "):
        # The device is recognized by the message inside, like its fields.
        event = replace(event, msg=without_repeat(event.msg))
    msg_upper = event.msg.upper()
    app_upper = (event.app or "").upper()
    # Only a %FAC-SEV-MNEMONIC code in the message identifies Cisco; a plain
    # event_code= field from any other application must not.
    cisco_code = device_code(event) or ""

    if _names(app_upper, "ASA") or cisco_code.startswith(("ASA-", "FTD-", "PIX-", "FWSM-", "NGIPS-")):
        return CISCO_ASA
    if _names(app_upper, "IOS"):
        return CISCO_IOS
    if _names(app_upper, "F5") or ("BIG-IP" in msg_upper and opens_with_product(event, _BIG_IP_RE)):
        return F5
    pairs = ("logid" in event.kv or "log_id" in event.kv) and opens_with_pair(event)
    if pairs and "logid" in event.kv and _FORTINET_KEYS & event.kv.keys():
        return FORTINET
    if pairs and "log_id" in event.kv:
        product = _FORTINET_PRODUCTS.get(event.kv.get("device_id", "")[:2])
        if product is not None:
            return {**FORTINET, "deviceProduct": product, "eventClassId": "fortinet.%(log_id)s"}
        if _SOPHOS_KEYS & event.kv.keys():
            return SOPHOS
    if "VMWARE" in app_upper or (
        "linux.src" not in event.extras and ("VMWARE" in msg_upper or "ESXI" in msg_upper) and _VMWARE_RE.search(event.msg)
    ):
        return VMWARE
    if cisco_code:
        # Other %FAC-SEV-MNEMONIC codes are Cisco IOS style.
        return CISCO_IOS
    return LINUX


__all__ = [
    "CEFEvent",
    "ParsedEvent",
    "NormalizedEvent",
    "ParseResult",
    "StreamConverter",
    "convert_line",
    "normalize_event",
    "parse_syslog",
    "to_cef",
]
