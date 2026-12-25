from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Dict, Mapping, Optional

from .normalizer import NormalizedEvent
from .utils import cef_escape, cef_escape_header, encodable, is_ip

logger = logging.getLogger(__name__)

# The CEF:0 header slots a mapping may supply a template for, in wire order.
# Single source of truth: mapping validation in api.py checks exactly these.
HEADER_KEYS = (
    "deviceVendor", "deviceProduct", "deviceVersion", "eventClassId", "name",
)

# Custom-field labels pair with the key they describe: cs1Label -> cs1.
# Only the dictionary's own *Label keys pair this way; a custom extension
# that merely ends in "Label" (classificationLabel) is independent data.
_LABEL_SUFFIX = "Label"

_PLAIN_TEMPLATE_RE = re.compile(r"%\(([^()]+)\)s")

# Templates whose render failure has already been logged at warning level.
# They come from mapping files, so the set stays as small as the mappings.
_warned_templates: set = set()


DEFAULT_MAPPING = {
    "deviceVendor": "Generic",
    "deviceProduct": "Syslog",
    "deviceVersion": "1.0",
    "eventClassId": "syslog",
    "name": "%(message_short)s",
    "severity_map": {
        "0": "10",
        "1": "8",
        "2": "7",
        "3": "6",
        "4": "5",
        "5": "3",
        "6": "2",
        "7": "1",
    },
    "extensions": {
        "msg": "%(msg)s",
        # The syslog HOSTNAME identifies the device that GENERATED the
        # event, so it is the source host (shost) — never the destination
        # (dhost), which is reserved for network-specific logs whose
        # payload names an actual destination. shost (max 1023) rather
        # than dvchost (max 100): RFC 5424 hostnames may reach 255 chars,
        # which would fail --strict against dvchost's dictionary limit.
        # Empty values are dropped, so this is a no-op for a hostless line.
        "shost": "%(host)s",
        # Event time (epoch milliseconds) parsed from the line, or the
        # processing time when the line carried no usable timestamp.
        "rt": "%(rt)s",
        # The raw line travels in a labeled custom string: rawEvent is a
        # consumer-side key producers must not set (see docs/cef_fields.md),
        # and every bundled mapping already uses this shape.
        "cs1Label": "rawEvent",
        "cs1": "%(raw)s",
    },
}


@lru_cache(maxsize=1024)
def _plain_field(template: str) -> Optional[str]:
    """The field name of a template that is just ``%(name)s``."""
    match = _PLAIN_TEMPLATE_RE.fullmatch(template)
    return match.group(1) if match else None


@lru_cache(maxsize=1)
def _label_pairs() -> Dict[str, str]:
    """Dictionary custom-field label -> the key it labels (cs1Label -> cs1)."""
    from .dictionary import cef_keys

    keys = cef_keys()
    return {
        key: key[: -len(_LABEL_SUFFIX)]
        for key in keys
        if key.endswith(_LABEL_SUFFIX) and key[: -len(_LABEL_SUFFIX)] in keys
    }


# The dictionary types the first key of each entry as IPv4; an IPv6 address
# goes to the second, whose label says what it is.
_IPV6_KEYS = {
    "src": ("c6a2", "Source IPv6 Address"),
    "dst": ("c6a3", "Destination IPv6 Address"),
    "sourceTranslatedAddress": ("c6a4", "Source Translated IPv6 Address"),
    "destinationTranslatedAddress": ("c6a1", "Destination Translated IPv6 Address"),
}
# How devices write "no translation".
_UNSPECIFIED = frozenset({"0.0.0.0", "::"})
_TRANSLATED_PORTS = {
    "sourceTranslatedPort": "sourceTranslatedAddress",
    "destinationTranslatedPort": "destinationTranslatedAddress",
}


def split_addresses(raw: Mapping[str, str]) -> Dict[str, str]:
    """Apply a mapping's ``"split_addresses": true`` to its extensions.

    A device logs IPv4 and IPv6 addresses in the same field, but the CEF
    dictionary has a key for each. Move an IPv6 address to its ``c6a`` key
    unless the mapping fills that key itself. Any other value stays where
    it is, so ``--validate`` and ``--strict`` still report a bad address.
    A translated port without a translated address (devices log port 0 when
    there was no NAT) is left out.
    """
    out: Dict[str, str] = {}
    for key, value in raw.items():
        if key in _TRANSLATED_PORTS:
            address = _TRANSLATED_PORTS[key]
            if raw.get(address, "::") in _UNSPECIFIED and _IPV6_KEYS[address][0] not in raw:
                continue
        elif value in _UNSPECIFIED and key.endswith("TranslatedAddress"):
            continue
        if ":" in value and key in _IPV6_KEYS:
            key6, label = _IPV6_KEYS[key]
            if key6 not in raw and is_ip(value):
                out[f"{key6}Label"] = label
                out[key6] = value
                continue
        out[key] = value
    return out


@dataclass
class CEFEvent:
    header: Dict[str, str]
    extensions: Dict[str, str]

    def render(self) -> str:
        extension_str = " ".join(f"{k}={v}" for k, v in self.extensions.items())
        return encodable("CEF:0|{deviceVendor}|{deviceProduct}|{deviceVersion}|{eventClassId}|{name}|{severity}|{extension}".format(
            extension=extension_str,
            **self.header,
        ))


class MappingResolver:
    def __init__(self, mapping: Mapping[str, Any]) -> None:
        merged = DEFAULT_MAPPING | mapping
        self.mapping = merged

    def resolve_header(self, fields: Mapping[str, Any]) -> Dict[str, str]:
        header = {}
        for key in HEADER_KEYS:
            template = self.mapping.get(key, DEFAULT_MAPPING[key])
            value = self._format(template, fields)
            if not value:
                # A template referencing missing fields must not leave an
                # empty CEF header slot; fall back to the default template.
                value = self._format(DEFAULT_MAPPING[key], fields)
            header[key] = cef_escape_header(value)
        severity = self._resolve_severity(fields)
        header["severity"] = severity
        return header

    def _resolve_severity(self, fields: Mapping[str, Any]) -> str:
        value = fields.get("severity")
        if value is None and "pri" in fields:
            # "pri" may come from an untrusted kv pair (pri=zzz), not just
            # a parsed <PRI> header; garbage must not abort the pipeline.
            try:
                _, value = divmod(int(fields.get("pri", 0)), 8)
            except (TypeError, ValueError):
                value = None
        if value is None:
            return "3"
        key = str(value)
        mapped = str(DEFAULT_MAPPING["severity_map"].get(key, value))
        # Programmatic mappings may naturally use integer keys/values while
        # JSON mappings always contain strings: {6: 9} is {"6": "9"}.
        for name, replacement in self.mapping.get("severity_map", {}).items():
            if str(name) == key:
                mapped = str(replacement)
        # The CEF:0 header severity slot must be numeric 0-10; anything
        # else (non-numeric kv severity, bad severity_map value) falls
        # back to the default rather than corrupting the header. ASCII
        # check required: str.isdigit() accepts Unicode digits like "²"
        # that int() rejects.
        # Length guard first: int() on a multi-thousand-digit string hits
        # Python 3.11+'s integer-conversion limit and raises. Valid CEF
        # severities are at most two characters ("10").
        if not (mapped.isascii() and mapped.isdigit() and len(mapped) <= 2) or int(mapped) > 10:
            return "3"
        return mapped

    def resolve_raw_extensions(self, fields: Mapping[str, Any]) -> Dict[str, str]:
        raw = {}
        merged = DEFAULT_MAPPING["extensions"].copy()
        user_extensions = self.mapping.get("extensions", {})
        # The default cs1/cs1Label pair is atomic: if a custom mapping
        # touches either member, drop both defaults so a custom cs1 is
        # not silently labeled "rawEvent" (nor a custom label attached
        # to the default raw line).
        if "cs1" in user_extensions or "cs1Label" in user_extensions:
            merged.pop("cs1", None)
            merged.pop("cs1Label", None)
        merged.update(user_extensions)
        for key, template in merged.items():
            # As in _format, without a call for each of the many keys a
            # device leaves out.
            name = _plain_field(template)
            if name is None:
                value = self._format(template, fields)
            elif name in fields:
                value = str(fields[name])
            else:
                continue
            if value:
                raw[key] = str(value)
        # A label (cs1Label, cn1Label, flexString1Label, ...) is a constant
        # and always renders, while its paired value is dropped when the
        # template resolves empty. A label without its value describes
        # nothing, so drop it too (#111).
        labels = _label_pairs()
        for key in [k for k in raw if k in labels]:
            if labels[key] not in raw:
                del raw[key]
        if self.mapping.get("split_addresses"):
            return split_addresses(raw)
        return raw

    def resolve_extensions(self, fields: Mapping[str, Any]) -> Dict[str, str]:
        return {k: cef_escape(v) for k, v in self.resolve_raw_extensions(fields).items()}

    def _format(self, template: str, fields: Mapping[str, Any]) -> str:
        # Most templates name one field, and most fields are not in the log:
        # look those up instead of raising and catching a KeyError for each.
        name = _plain_field(template)
        if name is not None:
            return str(fields[name]) if name in fields else ""
        try:
            return template % fields
        except KeyError as exc:
            logger.debug("Missing key %s for template %s", exc, template)
            return ""
        except (ValueError, TypeError) as exc:
            # The same template fails again for every event of a stream;
            # warn once so a misconfigured mapping cannot flood the log.
            if template in _warned_templates:
                logger.debug("Invalid template %r: %s", template, exc)
            else:
                _warned_templates.add(template)
                logger.warning(
                    "Invalid template %r: %s (repeats of this template are logged at debug level)",
                    template, exc,
                )
            return ""


def build_cef(
    event: NormalizedEvent,
    mapping: Mapping[str, Any],
    *,
    validate: bool = False,
    strict: bool = False,
) -> CEFEvent:
    resolver = MappingResolver(mapping)
    fields = event.as_field_dict()
    header = resolver.resolve_header(fields)
    raw = resolver.resolve_raw_extensions(fields)
    if validate or strict:
        from .validation import CEFValidationError, validate_extensions

        findings = validate_extensions(raw)
        for finding in findings:
            logger.warning("CEF validation: %s", finding)
        fatal = [f for f in findings if f.fatal]
        if strict and fatal:
            raise CEFValidationError("; ".join(str(f) for f in fatal))
    extensions = {k: cef_escape(v) for k, v in raw.items()}
    return CEFEvent(header=header, extensions=extensions)


__all__ = ["CEFEvent", "build_cef"]
