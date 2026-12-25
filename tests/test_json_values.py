"""JSON values journald and rsyslog emit that are easy to lose."""

import json

import pytest

from syslogcef import convert_line, normalize_event, parse_syslog


def journald(**fields):
    return json.dumps({"_HOSTNAME": "h1", "SYSLOG_IDENTIFIER": "app", **fields})


def test_journald_binary_message_is_decoded():
    # journalctl -o json writes a field holding non-printable bytes as an
    # array of byte values.
    text = "h\u00e9llo\x1b[0m"
    ev = parse_syslog(journald(MESSAGE=list(text.encode())))
    assert ev.msg == text


def test_journald_invalid_utf8_message_is_replaced_not_dropped():
    assert parse_syslog(journald(MESSAGE=[0x68, 0xFF, 0x69])).msg == "h\ufffdi"


def test_journald_repeated_field_and_null():
    assert parse_syslog(journald(MESSAGE=["first", "second"])).msg == "first second"
    assert parse_syslog(journald(MESSAGE=[[104, 105], "x"])).msg == "hi x"
    # Null marks a field too large for journalctl to print.
    assert parse_syslog(journald(MESSAGE=None)).msg == ""


@pytest.mark.parametrize("value", [[256, 1], [-1], [True, False], [1.5], [{"a": 1}], {"a": 1}])
def test_journald_odd_message_values_never_raise(value):
    assert convert_line(journald(MESSAGE=value)).startswith("CEF:0|")


@pytest.mark.parametrize("priority", [0, "0"])
def test_journald_emergency_priority(priority):
    ev = normalize_event(parse_syslog(journald(MESSAGE="panic", PRIORITY=priority)))
    assert ev.severity == 0
    assert convert_line(journald(MESSAGE="panic", PRIORITY=priority)).split("|")[6] == "10"


def test_rsyslog_pri_zero():
    ev = parse_syslog('{"msg":" boom","hostname":"h1","programname":"kernel","pri":0}')
    assert (ev.pri, ev.facility, ev.severity) == (0, 0, 0)


def test_empty_pri_falls_through_to_the_next_alias():
    ev = parse_syslog('{"message":"x","host":"h1","pri":"","syslogpriority":4,"@timestamp":"2026-12-01T12:34:56Z"}')
    assert ev.pri == 4


def test_numeric_zero_message_is_kept():
    assert parse_syslog('{"message":0,"host":"h1","programname":"p"}').msg == "0"
