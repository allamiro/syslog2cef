"""Pattern files that ship with syslogcef, one per product.

Each is an ordinary pattern file, as described in ``docs/patterns.md``: copy
one, change it and load it with ``--patterns``. To support a further product
for everyone, add a file here; the tests run its examples.

They are tried on a message no parser recognized the device of, after the
patterns given with ``--patterns``.
"""

from __future__ import annotations

import json
from importlib import resources
from typing import Any, List, Tuple


def bundled_files() -> List[Tuple[str, Any]]:
    """``(file name, content)`` of every bundled pattern file, by name."""
    found = []
    for entry in sorted(resources.files("syslogcef.patterns").iterdir(), key=lambda item: item.name):
        if entry.name.endswith(".json"):
            found.append((entry.name, json.loads(entry.read_text(encoding="utf-8"))))
    return found


__all__ = ["bundled_files"]
