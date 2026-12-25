"""What devices call things, kept as data: ``load_fields("devices")``.

``cisco.json``
    The texts of Cisco messages by message ID, with the place of each value.
``devices.json``
    The names or CSV columns of further devices the parsers know.
``json.json``
    The names JSON logs give to addresses, ports and users.

A product that needs no code of its own belongs in ``syslogcef/patterns``.
"""

from __future__ import annotations

import json
from importlib import resources
from typing import Any, Dict


def load_fields(name: str) -> Dict[str, Any]:
    with resources.files("syslogcef.fields").joinpath(f"{name}.json").open("r", encoding="utf-8") as fp:
        return json.load(fp)


__all__ = ["load_fields"]
