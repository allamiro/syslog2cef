"""Read a structured message by names or positions, without a regex.

A pattern file entry with a ``format`` key uses one of these::

    {"name": "acme_waf", "match": "msg", "app": "acme",
     "format": "json",
     "fields": {"src": ["client.ip", "clientIp"], "act": "verdict"},
     "values": {"act": {"Deny": "denied", "Pass": "permitted"}},
     "vendor": "Acme", "product": "WAF"}

``json``  names are keys, or paths such as ``client.ip`` and ``peers.0.ip``.
          The last key may hold dots itself: ``output_fields.fd.name``.
``kv``    names are keys; ``pair_separator`` and ``value_separator`` adapt it.
``csv``   names are column numbers counted from 1, or names from ``columns``.

The text comes from the network. A placeholder for "no value" is dropped, and
so is a value that does not fit the CEF key it is meant for.
"""

from __future__ import annotations

import csv
import json
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .utils import KEY_VALUE_RE, load_json, split_endpoint

KINDS = ("json", "kv", "csv")
_OPTIONS = {
    "json": frozenset({"type"}),
    "kv": frozenset({"type", "pair_separator", "value_separator"}),
    "csv": frozenset({"type", "delimiter", "columns"}),
}
_NOTHING = frozenset({"", "-", "N/A", "n/a", "NA", "None", "none", "null", "(null)", "unknown", "Unknown"})
_FIELD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PRI_RE = re.compile(r"<\d{1,3}>\s*")
_PORT_OF = {"src": "spt", "dst": "dpt"}
# Longer JSON than this is not read: the time to parse it is not worth it.
_JSON_MAX = 262144


class FormatError(ValueError):
    """A ``format``, ``fields`` or ``values`` key is not valid."""


def without_priority(text: str) -> str:
    match = _PRI_RE.match(text)
    return text[match.end():] if match else text


def _scalar(value: Any) -> Optional[str]:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    if isinstance(value, list) and value and isinstance(value[0], (str, int, float)):
        return _scalar(value[0])
    return None


def _json_path(data: Any, path: str) -> Optional[str]:
    if isinstance(data, dict) and path in data:
        return _scalar(data[path])
    keys = path.split(".")
    for index, key in enumerate(keys):
        if isinstance(data, dict):
            if key not in data:
                # A name may hold dots itself: "output_fields": {"fd.cip": ...}
                return _scalar(data.get(".".join(keys[index:])))
            data = data[key]
        elif isinstance(data, list) and key.isdecimal() and len(key) < 4 and int(key) < len(data):
            data = data[int(key)]
        else:
            return None
    return _scalar(data)


class MessageFormat:
    """A validated ``format`` specification with its ``fields``."""

    def __init__(self, spec: Any, fields: Any = None) -> None:
        options = {"type": spec} if isinstance(spec, str) else spec
        if not isinstance(options, dict) or options.get("type") not in KINDS:
            raise FormatError(f"'format' must be one of {', '.join(KINDS)}, or an object with such a 'type'")
        self.kind: str = options["type"]
        unknown = sorted(set(options) - _OPTIONS[self.kind])
        if unknown:
            raise FormatError(f"'format' of type {self.kind!r} does not take {unknown}")
        for name in ("pair_separator", "value_separator", "delimiter"):
            if name in options and (not isinstance(options[name], str) or not options[name]):
                raise FormatError(f"'{name}' must be a non-empty string")
        self.pair_separator: Optional[str] = options.get("pair_separator")
        self.value_separator: str = options.get("value_separator", "=")
        self.delimiter: str = options.get("delimiter", ",")
        if len(self.delimiter) != 1:
            raise FormatError("'delimiter' must be one character")
        columns = options.get("columns")
        if columns is not None and (not isinstance(columns, list) or not columns or any(not isinstance(c, str) for c in columns)):
            raise FormatError("'columns' must be a list of names, \"\" for a column to skip")
        self.columns: Tuple[str, ...] = tuple(columns or ())
        self.fields = self._validate_fields(fields)

    def _validate_fields(self, fields: Any) -> Optional[Dict[str, Tuple[Any, ...]]]:
        if fields is None:
            if self.kind == "csv" and not self.columns:
                raise FormatError("csv needs 'fields' or 'columns'")
            return None
        if not isinstance(fields, dict) or not fields:
            raise FormatError("'fields' must be an object of field: name in the log")
        checked: Dict[str, Tuple[Any, ...]] = {}
        for name, sources in fields.items():
            if not _FIELD_RE.fullmatch(name):
                raise FormatError(f"field name {name!r} may only hold letters, digits and '_'")
            items = sources if isinstance(sources, list) else [sources]
            if not items:
                raise FormatError(f"'fields' entry {name!r} is empty")
            for item in items:
                column = self.kind == "csv" and isinstance(item, int) and not isinstance(item, bool) and 0 < item < 10000
                if self.kind == "csv" and not column and item not in self.columns:
                    raise FormatError(f"'fields' entry {name!r}: {item!r} is neither a column number from 1 nor one of 'columns'")
                if self.kind != "csv" and (not isinstance(item, str) or not item):
                    raise FormatError(f"'fields' entry {name!r}: {item!r} must be a name")
            checked[name] = tuple(self.columns.index(i) + 1 if self.kind == "csv" and isinstance(i, str) else i for i in items)
        return checked

    def field_names(self) -> List[str]:
        return list(self.fields) if self.fields is not None else [name for name in self.columns if _FIELD_RE.fullmatch(name)]

    def read(self, text: str) -> Optional[Dict[str, str]]:
        """The fields of *text*, or ``None`` when it is not of this format."""
        if self.kind == "json":
            return self._json(text)
        if self.kind == "csv":
            return self._csv(text)
        return self._kv(text)

    def _pick(self, get: Any) -> Dict[str, str]:
        found: Dict[str, str] = {}
        for name, sources in (self.fields or {}).items():
            for source in sources:
                value = get(source)
                if value is not None and value.strip() not in _NOTHING:
                    found[name] = value.strip()
                    break
        for name, port in _PORT_OF.items():
            # "192.0.2.1:443", where the device writes both in one value.
            address, own_port = split_endpoint(found[name]) if name in found else (None, None)
            if address and own_port:
                found[name] = address
                found.setdefault(port, own_port)
        return found

    def _json(self, text: str) -> Optional[Dict[str, str]]:
        text = text.lstrip()
        if text[:1] != "{" or len(text) > _JSON_MAX:
            return None
        try:
            data = load_json(text)
        except ValueError:
            return None
        if self.fields is None:
            return {key: str(_scalar(value)) for key, value in data.items() if _FIELD_RE.fullmatch(key) and _scalar(value) is not None}
        return self._pick(lambda path: _json_path(data, path))

    def own_part(self, text: str) -> Optional[str]:
        """The JSON record with the objects emptied that no field is read from.

        ``None`` when there are none. A record of another program may hold
        anything in such an object, the query of a web request for example.
        """
        if self.fields is None:
            return None
        try:
            data = load_json(text)
        except ValueError:
            return None
        read = {path.split(".", 1)[0] for paths in self.fields.values() for path in map(str, paths)}
        others = {key: type(value)() for key, value in data.items() if key not in read and value and isinstance(value, (dict, list))}
        return json.dumps({**data, **others}, ensure_ascii=False) if others else None

    def _csv(self, text: str) -> Optional[Dict[str, str]]:
        try:
            values = next(csv.reader([text], delimiter=self.delimiter, skipinitialspace=True))
        except (csv.Error, StopIteration):
            return None
        if len(values) < 2:
            return None
        if self.fields is None:
            return {name: value for name, value in zip(self.columns, values) if _FIELD_RE.fullmatch(name) and value not in _NOTHING}
        return self._pick(lambda column: values[column - 1] if column <= len(values) else None)

    def _kv(self, text: str) -> Optional[Dict[str, str]]:
        pairs: Dict[str, str] = {}
        repeated = set()

        def add(key: str, value: str) -> None:
            if pairs.setdefault(key, value) != value:
                repeated.add(key)

        if self.pair_separator is None and self.value_separator == "=":
            for match in KEY_VALUE_RE.finditer(text):
                add(match.group("key"), match.group("value"))
        else:
            for part in text.split(self.pair_separator) if self.pair_separator else text.split():
                key, separator, value = part.partition(self.value_separator)
                if separator:
                    add(key.strip(), value.strip())
        for key in repeated:
            # A value sent by a client may hold what looks like another pair.
            # Which of the two the device wrote cannot be told.
            del pairs[key]
        for key, value in pairs.items():
            if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
                pairs[key] = value[1:-1]
        if not pairs:
            return None
        if self.fields is None:
            return {key: value for key, value in pairs.items() if _FIELD_RE.fullmatch(key)}
        return self._pick(pairs.get)


def check_values(values: Any) -> Dict[str, Dict[str, str]]:
    """Validate a ``values`` table: field -> {value in the log: value to report}."""
    if not isinstance(values, dict):
        raise FormatError("'values' must be an object of field: {value: replacement}")
    checked = {}
    for name, table in values.items():
        if not isinstance(table, dict) or any(isinstance(v, bool) or not isinstance(v, (str, int)) for v in table.values()):
            raise FormatError(f"'values' entry {name!r} must be an object of value: replacement")
        checked[name] = {str(key).lower(): str(value) for key, value in table.items()}
    return checked


def translate(fields: Mapping[str, str], values: Mapping[str, Mapping[str, str]]) -> Dict[str, str]:
    """Replace the values that a ``values`` table names; case does not matter."""
    return {name: values[name].get(value.lower(), value) if name in values else value for name, value in fields.items()}


__all__ = ["MessageFormat", "FormatError", "KINDS", "check_values", "translate", "without_priority"]
