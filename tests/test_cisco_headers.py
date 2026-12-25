"""Cisco header layouts beyond "seq: timestamp: %CODE".

IOS prepends a message counter, an origin-id and a sequence number, each
optional; NX-OS puts the year first; ASA/FTD may omit the timestamp or use
the EMBLEM layout. All of them used to fall through to the adaptive or raw
parser, which left the clock zone in the message and dropped the hostname.
"""

import time
from datetime import datetime, timezone

import pytest

from syslogcef import convert_line, normalize_event, parse_syslog

NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)
SYS = "%SYS-5-CONFIG_I: Configured from console by vty2 (10.34.195.36)"


def parse(line):
    return parse_syslog(line, now=NOW)


@pytest.mark.parametrize(
    "prefix, host, seq",
    [
        ("123: ", None, "123"),
        ("rtr1: ", "rtr1", None),
        ("123: rtr1: ", "rtr1", "123"),
        ("rtr1: 123: ", "rtr1", "123"),
        ("123: 000045: ", None, "000045"),
        ("123: rtr1.example.net: 000045: ", "rtr1.example.net", "000045"),
        ("123: 10.0.0.1: ", "10.0.0.1", "123"),
        ("123: 2001:db8::1: ", "2001:db8::1", "123"),
    ],
)
def test_ios_counter_origin_id_and_sequence(prefix, host, seq):
    ev = parse(f"<189>{prefix}*Dec  1 18:46:11.123: {SYS}")
    assert ev.source_hint == "cisco"
    assert ev.pri == 189
    assert ev.host == host
    assert ev.sd.get("cisco.sequence") == seq
    assert ev.ts == datetime(2026, 12, 1, 18, 46, 11, 123000, tzinfo=timezone.utc)
    assert ev.msg == SYS


def test_ios_zone_is_applied_not_left_in_the_message():
    ev = parse(f"<189>123: rtr1: Dec  1 18:46:11.123 EST: {SYS}")
    assert ev.msg == SYS
    assert ev.ts.astimezone(timezone.utc).hour == 23


def test_origin_id_reaches_dvchost():
    cef = convert_line(f"<189>123: rtr1: *Dec  1 18:46:11.123: {SYS}", now=NOW)
    assert cef.startswith("CEF:0|Cisco|IOS|auto|ios.SYS-5-CONFIG_I|%SYS-5-CONFIG_I: ")
    assert " dvchost=rtr1 " in cef


def test_nxos_year_first():
    ev = parse("<189>: 2025 Dec  1 12:34:56.5 UTC: %ETHPORT-5-IF_UP: Interface Ethernet1/1 is up")
    assert ev.source_hint == "cisco"
    assert ev.host is None
    assert ev.ts == datetime(2025, 12, 1, 12, 34, 56, 500000, tzinfo=timezone.utc)
    assert ev.ts_orig == "2025 Dec 1 12:34:56.5"
    assert ev.msg.startswith("%ETHPORT-5-IF_UP: ")


@pytest.mark.parametrize("uptime", ["00:00:46", "1d02h", "3w4d", "1y12w"])
def test_ios_uptime_is_not_a_date_and_no_host_is_invented(uptime):
    ev = parse(f"<189>45: {uptime}: {SYS}")
    assert ev.source_hint == "cisco"
    assert (ev.ts, ev.ts_orig, ev.host) == (None, uptime, None)
    assert ev.sd["cisco.sequence"] == "45"
    assert ev.msg == SYS


def test_asa_without_timestamp_does_not_report_the_converter_as_the_device():
    line = "<166>%ASA-6-302014: Teardown TCP connection 1 for outside:10.1.1.1/5 to inside:10.2.2.2/6"
    ev = parse(line)
    assert (ev.source_hint, ev.host, ev.ts, ev.pri) == ("cisco", None, None, 166)
    assert "dvchost=" not in convert_line(line)


def test_asa_emblem_layout_and_message_class():
    ev = normalize_event(parse("<166>:Dec 01 12:34:56 UTC: %ASA-session-6-305011: Built dynamic TCP translation"))
    assert ev.source_hint == "cisco"
    assert ev.msg.startswith("%ASA-session-6-305011: ")
    # The class word is optional decoration: rules key on ASA-<sev>-<id>.
    assert ev.kv["event_code"] == "ASA-6-305011"


def test_iso_timestamp_with_detached_colon():
    ev = parse("<166>2026-12-01T12:34:56Z fw1 : %FTD-6-302013: Built inbound TCP connection 1")
    assert ev.host == "fw1"
    assert ev.msg == "%FTD-6-302013: Built inbound TCP connection 1"


@pytest.mark.parametrize(
    "line, hint, host",
    [
        # An ordinary syslog header keeps its parser and host.
        ("<166>Dec 01 2026 12:34:56 fw1 : %ASA-6-302013: Built", "rfc3164", "fw1"),
        ("<13>Dec  1 12:34:56 web1 app: rate at 50%CPU-5-X: busy", "journald", None),
        ("disk usage at 90%, see %HOME", "unknown", None),
    ],
)
def test_neighbouring_formats_are_not_claimed(line, hint, host):
    ev = parse(line)
    assert ev.source_hint != "cisco"
    if host:
        assert (ev.source_hint, ev.host) == (hint, host)


def test_hostile_prefix_stays_fast():
    start = time.perf_counter()
    for line in ("a:" * 50_000, "a: " * 50_000, "1: " * 50_000, "%A-" * 30_000):
        convert_line(line)
    assert time.perf_counter() - start < 5
