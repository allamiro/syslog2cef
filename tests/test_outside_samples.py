"""Lines collected by other projects, from devices this project does not own.

``tests/samples/*.jsonl`` holds one line per record with what the converter
reports for it, so that a change in any vendor's output shows up in review.
After an intended change, rewrite the expectations and read the diff:

    SYSLOGCEF_UPDATE_SAMPLES=1 python -m pytest tests/test_outside_samples.py
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from syslogcef import convert_line, normalize_event, parse_syslog
from syslogcef.api import _guess_mapping
from syslogcef.cef import MappingResolver
from syslogcef.utils import guess_hostname

SAMPLES = sorted((Path(__file__).parent / "samples").glob("*.jsonl"))
UPDATE = os.environ.get("SYSLOGCEF_UPDATE_SAMPLES") == "1"
NOW = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)

# Copies of the text, and values that depend on when or where the test runs.
SKIPPED = {"cs1", "cs1Label", "msg", "rt"}

_UNESCAPED_PIPE = re.compile(r"(?<!\\)(?:\\\\)*\|")
_UNESCAPED_KEY = re.compile(r"(?:^| )[A-Za-z0-9_.]+=")


def summary(line):
    event = normalize_event(parse_syslog(line, now=NOW))
    resolver = MappingResolver(_guess_mapping(event))
    fields = event.as_field_dict()
    header = resolver.resolve_header(fields)
    result = {
        "vendor": f"{header['deviceVendor']}|{header['deviceProduct']}",
        "event": header["eventClassId"],
    }
    own_name = guess_hostname()
    for key, value in resolver.resolve_raw_extensions(fields).items():
        if key not in SKIPPED and not (key in ("shost", "dvchost") and value == own_name):
            result[key] = value[:200]
    return result


def read(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.mark.parametrize("path", SAMPLES, ids=lambda path: path.stem)
def test_reported_fields(path):
    records = read(path)
    if UPDATE:
        lines = [json.dumps({**record, "expect": summary(record["line"])}, ensure_ascii=False) for record in records]
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return
    wrong = [
        f"{record['device']}: {record['line'][:200]}\n  expected {record['expect']}\n  got      {found}"
        for record in records
        for found in [summary(record["line"])]
        if found != record["expect"]
    ]
    assert not wrong, f"{len(wrong)} of {len(records)} differ:\n" + "\n".join(wrong[:10])


@pytest.mark.parametrize("path", SAMPLES, ids=lambda path: path.stem)
def test_records_are_well_formed(path):
    for record in read(path):
        cef = convert_line(record["line"])
        parts = _UNESCAPED_PIPE.split(cef, maxsplit=7)
        assert len(parts) == 8 and parts[0] == "CEF:0", record["line"]
        assert re.fullmatch(r"\d|10", parts[6]), record["line"]
        assert "\n" not in cef and "\r" not in cef and "\0" not in cef, record["line"]
        assert _UNESCAPED_KEY.match(parts[7]), record["line"]


@pytest.mark.skipif(not (Path(__file__).parent / "samples").is_dir(), reason="the sdist has no samples")
def test_samples_are_there():
    assert {path.stem for path in SAMPLES} == {"azure-sentinel", "crowdsec-hub", "logstash-patterns-core", "sc4s"}
    assert sum(len(read(path)) for path in SAMPLES) > 1000
