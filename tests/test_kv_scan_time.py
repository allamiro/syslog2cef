"""Key=value scanning takes time linear in the length of the line."""

import random
import re
import time

import pytest

from syslogcef import convert_line
from syslogcef.utils import KEY_VALUE_RE

# The expression before keys were anchored to the start of a token.
UNANCHORED_RE = re.compile(KEY_VALUE_RE.pattern.replace("(?<![A-Za-z0-9_.-])", "", 1))


@pytest.mark.parametrize("unit", ["a", "9", "A-", "a.", "a='", 'a="', "a=,", "a=b,", 'a="\\', "a ", ",a"])
def test_long_lines_convert_quickly(unit):
    line = "<13>Dec  1 12:34:56 h1 app: " + (unit * 60_000)[:60_000]
    start = time.perf_counter()
    convert_line(line)
    assert time.perf_counter() - start < 2


def test_anchoring_changes_no_match():
    assert UNANCHORED_RE.pattern != KEY_VALUE_RE.pattern
    rng = random.Random(7)
    for _ in range(20_000):
        text = "".join(rng.choice("ab-.=,\"'\\ \t|") for _ in range(rng.randrange(24)))
        assert [m.span() for m in KEY_VALUE_RE.finditer(text)] == [m.span() for m in UNANCHORED_RE.finditer(text)], text
