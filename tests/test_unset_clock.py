"""A device clock that was never set does not date the event."""

import re
from datetime import datetime, timezone

import pytest

from syslogcef import convert_line


def rt(line):
    return int(re.search(r" rt=(-?\d+)", convert_line(line, strict=True)).group(1)) / 1000


@pytest.mark.parametrize(
    "stamp", ["1970-01-01T00:00:05Z", "1970-01-12T00:00:00Z", "1970-12-31T23:59:59Z", "0024-01-15T10:20:30Z"]
)
def test_unset_clock_uses_the_conversion_time(stamp):
    before = datetime.now(timezone.utc).timestamp() - 1
    assert before <= rt(f"<13>1 {stamp} h app - - - hello") <= before + 60


def test_old_archives_keep_their_date():
    assert rt("<13>1 1995-06-01T00:00:00Z h app - - - hello") == datetime(1995, 6, 1, tzinfo=timezone.utc).timestamp()
