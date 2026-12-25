"""Messages that are CEF or LEEF records already.

Many products (web application firewalls, endpoint suites, mail gateways)
send CEF or LEEF inside syslog. :func:`read` takes such a record apart and
returns a mapping that keeps what the product said about itself: its vendor,
product, event ID, name, severity and fields.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Mapping, Optional, Tuple

from .validation import valid_fields

HEADER_KEYS = ("deviceVendor", "deviceProduct", "deviceVersion", "eventClassId", "name")

_FIELD = r"((?:\\.|[^|\\])*)"
# The syslog tag ends at a colon, so "CEF:0|..." may arrive as program "CEF"
# and message "0|...". A product may write one word of its own in front.
# One word may come first, but none in brackets or quotes: that is a value
# which another program logged.
_WORD = r"(?![\[('\"<{])[^\s|:=]{1,64}"
_CEF_RE = re.compile(rf"(?:{_WORD}(?:(?:\s-)?:\s?|\s))?CEF:\s?\d{{1,2}}\|{_FIELD}\|{_FIELD}\|{_FIELD}\|{_FIELD}\|{_FIELD}\|\s*([\w-]{{0,16}})\s*(?:\||$)", re.DOTALL)
_LEEF_RE = re.compile(rf"(?:{_WORD}(?:(?:\s-)?:\s?|\s))?LEEF:\s?(\d)(?:\.\d)?\|{_FIELD}\|{_FIELD}\|{_FIELD}\|{_FIELD}\|", re.DOTALL)
_LEEF_DELIMITER_RE = re.compile(r"(?:(?:\\|0)?x([0-9A-Fa-f]{2,4})|([^\w\s|]))?\|")

# A key starts a pair when it follows whitespace; "=" inside a value is
# written "\=", so an unescaped one always belongs to a key.
_CEF_KEY_RE = re.compile(r"(?:(?<=\s)|^)([A-Za-z0-9_.]{1,128})=")
_CEF_ESCAPE_RE = re.compile(r"\\([\\=|nr])")
_HEADER_ESCAPE_RE = re.compile(r"\\([\\|])")

_SEVERITY_WORDS = {"low": "3", "medium": "6", "high": "8", "very-high": "10"}

_LEEF_KEYS = {
    "src": "src", "dst": "dst", "srcPort": "spt", "dstPort": "dpt", "proto": "proto", "usrName": "suser",
    "srcMAC": "smac", "dstMAC": "dmac", "srcBytes": "out", "dstBytes": "in", "cat": "cat", "action": "act",
    "url": "request", "reason": "reason", "identHostName": "shost",
    "srcPostNAT": "sourceTranslatedAddress", "dstPostNAT": "destinationTranslatedAddress",
    "srcPostNATPort": "sourceTranslatedPort", "dstPostNATPort": "destinationTranslatedPort",
}


# Some products write the full name of a field where its key belongs.
_CEF_FULL_NAMES = {
    "sourceAddress": "src", "sourcePort": "spt", "sourceUserName": "suser", "sourceHostName": "shost",
    "destinationAddress": "dst", "destinationPort": "dpt", "destinationUserName": "duser", "destinationHostName": "dhost",
}


def _unescape_value(value: str) -> str:
    return _CEF_ESCAPE_RE.sub(lambda m: {"n": "\n", "r": "\r"}.get(m.group(1), m.group(1)), value)


def _severity(text: str) -> Optional[str]:
    if text.isascii() and text.isdigit() and len(text) <= 2 and int(text) <= 10:
        return str(int(text))
    return _SEVERITY_WORDS.get(text.lower())


def _mapping(header: Mapping[str, str], extensions: Mapping[str, str], severity: Optional[str]) -> Dict[str, Any]:
    mapping: Dict[str, Any] = {name: value.replace("%", "%%") for name, value in header.items()}
    mapping["extensions"] = extensions
    if severity is not None:
        mapping["severity_map"] = {str(level): severity for level in range(8)}
    return mapping


def _header(values: Tuple[str, ...]) -> Dict[str, str]:
    return {name: _HEADER_ESCAPE_RE.sub(r"\1", value).strip() for name, value in zip(HEADER_KEYS, values)}


def _read_cef(text: str) -> Optional[Tuple[Dict[str, Any], Dict[str, str], Optional[str]]]:
    match = _CEF_RE.match(text)
    if match is None:
        return None
    header = _header(match.groups()[:5])
    fields: Dict[str, str] = {}
    body = text[match.end():]
    keys = list(_CEF_KEY_RE.finditer(body))
    # The record is passed on as it is: every pair, and no "rawEvent" copy,
    # since cs1 may be one of them. The defaults for "msg" and "shost" would
    # add the whole record, and call the sender the source.
    extensions = {name: f"%(cef.ext.{name})s" for name in ("msg", "shost", "cs1", "cs1Label")}
    for index, key in enumerate(keys):
        end = keys[index + 1].start() if index + 1 < len(keys) else len(body)
        name = _CEF_FULL_NAMES.get(key.group(1), key.group(1))
        # A repeated key is not valid CEF; the first is the product's own.
        if f"cef.ext.{name}" not in fields:
            fields[f"cef.ext.{name}"] = _unescape_value(body[key.end():end].strip())
            extensions[name] = f"%(cef.ext.{name})s"
    if "cef.ext.dvchost" not in fields:
        extensions["dvchost"] = "%(device_host)s"
        if "cef.ext.shost" not in fields:
            extensions["shost"] = "%(device_host_long)s"
    severity = _severity(match.group(6))
    return _mapping(header, extensions, severity), fields, severity


def _read_leef(text: str) -> Optional[Tuple[Dict[str, Any], Dict[str, str], Optional[str]]]:
    match = _LEEF_RE.match(text)
    if match is None:
        return None
    header = _header(match.groups()[1:])
    fields: Dict[str, str] = {}
    position, delimiter = match.end(), "\t"
    if match.group(1) == "2":
        chosen = _LEEF_DELIMITER_RE.match(text, position)
        if chosen:
            position = chosen.end()
            if chosen.group(1):
                delimiter = chr(int(chosen.group(1), 16))
            elif chosen.group(2):
                delimiter = chosen.group(2)
    body = text[position:]
    if delimiter == "\t" and "\t" not in body:
        # rsyslog writes a tab as "#011"; some senders use the header's "|".
        delimiter = "#011" if "#011" in body else "|"
    pairs: Dict[str, str] = {}
    for part in body.split(delimiter):
        key, equals, value = part.partition("=")
        if equals:
            pairs.setdefault(key.strip(), value.strip())
    values: Dict[str, Optional[str]] = {}
    for key, name in _LEEF_KEYS.items():
        value = pairs.get(key)
        if value and value not in ("N/A", "-", "0.0.0.0", "::"):
            values[name] = value
    # LEEF counts severity from 1 to 10, as CEF does from 0.
    severity = _severity(pairs.get("sev", ""))
    header["name"] = pairs.get("name") or pairs.get("eventDesc") or header["eventClassId"]
    extensions = {"msg": "%(leef.ext.msg)s", "dvchost": "%(device_host)s", "shost": "%(device_host_long)s"}
    for name, value in valid_fields(values).items():
        fields[f"leef.ext.{name}"] = value
        extensions[name] = f"%(leef.ext.{name})s"
    extensions.update({"cs1Label": "rawEvent", "cs1": "%(raw)s"})
    mapping = _mapping(header, extensions, severity)
    mapping["split_addresses"] = True
    return mapping, fields, severity


def read(app: Optional[str], msg: str) -> Optional[Tuple[Dict[str, Any], Dict[str, str], Optional[str]]]:
    """Return ``(mapping, fields, severity)`` for a CEF or LEEF record, else ``None``."""
    if app in ("CEF", "LEEF"):
        msg = f"{app}:{msg}"
    msg = msg.lstrip()
    # Only a record at the start counts: elsewhere it may be quoted text.
    if "CEF:" in msg[:72]:
        return _read_cef(msg)
    if "LEEF:" in msg[:72]:
        return _read_leef(msg)
    return None


__all__ = ["read"]
