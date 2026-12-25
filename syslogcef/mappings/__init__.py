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
    "CISCO_ISE",
    "F5",
    "FORTINET",
    "GENERIC",
    "JUNIPER_SRX",
    "LINUX",
    "MERAKI",
    "MIKROTIK",
    "NETSCALER",
    "PALO_ALTO",
    "PFSENSE",
    "SONICWALL",
    "SOPHOS",
    "SYMANTEC_EP",
    "VMWARE",
    "WATCHGUARD",
    "WINDOWS",
]


def _load(name: str) -> Mapping[str, Any]:
    with resources.files("syslogcef.mappings").joinpath(f"{name}.json").open("r", encoding="utf-8") as fp:
        return json.load(fp)


# Every bundled mapping by name.
BUNDLED: Dict[str, Mapping[str, Any]] = {
    name: _load(name)
    for name in (
        "checkpoint", "cisco_asa", "cisco_ios", "cisco_ise", "f5", "fortinet", "generic", "juniper_srx",
        "linux", "meraki", "mikrotik", "netscaler", "palo_alto", "pfsense", "sonicwall", "sophos",
        "symantec_ep", "vmware", "watchguard", "windows",
    )
}

CHECKPOINT = BUNDLED["checkpoint"]
CISCO_ASA = BUNDLED["cisco_asa"]
CISCO_IOS = BUNDLED["cisco_ios"]
CISCO_ISE = BUNDLED["cisco_ise"]
F5 = BUNDLED["f5"]
FORTINET = BUNDLED["fortinet"]
GENERIC = BUNDLED["generic"]
JUNIPER_SRX = BUNDLED["juniper_srx"]
LINUX = BUNDLED["linux"]
MERAKI = BUNDLED["meraki"]
MIKROTIK = BUNDLED["mikrotik"]
NETSCALER = BUNDLED["netscaler"]
PALO_ALTO = BUNDLED["palo_alto"]
PFSENSE = BUNDLED["pfsense"]
SONICWALL = BUNDLED["sonicwall"]
SOPHOS = BUNDLED["sophos"]
SYMANTEC_EP = BUNDLED["symantec_ep"]
VMWARE = BUNDLED["vmware"]
WATCHGUARD = BUNDLED["watchguard"]
WINDOWS = BUNDLED["windows"]


def load_mapping(name: str) -> Mapping[str, Any]:
    try:
        return BUNDLED[name]
    except KeyError as exc:
        raise KeyError(f"Unknown mapping {name!r}") from exc
