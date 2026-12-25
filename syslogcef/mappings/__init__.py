from __future__ import annotations

import json
from importlib import resources
from typing import Any, Dict, Mapping

__all__ = [
    "BUNDLED",
    "load_mapping",
    "CHECKPOINT",
    "CISCO_ASA",
    "CISCO_IOS",
    "F5",
    "FORTINET",
    "JUNIPER_SRX",
    "LINUX",
    "PALO_ALTO",
    "PFSENSE",
    "SOPHOS",
    "VMWARE",
]


def _load(name: str) -> Mapping[str, Any]:
    with resources.files("syslogcef.mappings").joinpath(f"{name}.json").open("r", encoding="utf-8") as fp:
        return json.load(fp)


# Every bundled mapping by name.
BUNDLED: Dict[str, Mapping[str, Any]] = {
    name: _load(name)
    for name in (
        "checkpoint", "cisco_asa", "cisco_ios", "f5", "fortinet", "juniper_srx",
        "linux", "palo_alto", "pfsense", "sophos", "vmware",
    )
}

CHECKPOINT = BUNDLED["checkpoint"]
CISCO_ASA = BUNDLED["cisco_asa"]
CISCO_IOS = BUNDLED["cisco_ios"]
F5 = BUNDLED["f5"]
FORTINET = BUNDLED["fortinet"]
JUNIPER_SRX = BUNDLED["juniper_srx"]
LINUX = BUNDLED["linux"]
PALO_ALTO = BUNDLED["palo_alto"]
PFSENSE = BUNDLED["pfsense"]
SOPHOS = BUNDLED["sophos"]
VMWARE = BUNDLED["vmware"]


def load_mapping(name: str) -> Mapping[str, Any]:
    try:
        return BUNDLED[name]
    except KeyError as exc:
        raise KeyError(f"Unknown mapping {name!r}") from exc
