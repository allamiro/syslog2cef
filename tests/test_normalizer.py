from __future__ import annotations

from datetime import datetime, timezone

import pytest

from syslogcef.api import convert_line, normalize_event, parse_syslog


NOW = datetime(2023, 1, 2, tzinfo=timezone.utc)


def test_derives_src_dst_from_ip_suffixed_keys():
    line = "<166>Jan  1 12:34:56 fw1 app: connection src_ip=1.2.3.4 dst_ip=5.6.7.8"
    event = normalize_event(parse_syslog(line, now=NOW))
    assert event.kv["src"] == "1.2.3.4"
    assert event.kv["dst"] == "5.6.7.8"


def test_extracts_cisco_style_event_code():
    line = "<166>Jan  1 12:34:56 fw1 app: %ASA-6-302013: Built inbound TCP connection"
    event = normalize_event(parse_syslog(line, now=NOW))
    assert event.kv["event_code"] == "ASA-6-302013"


def test_timestamp_is_timezone_aware():
    line = "<166>Jan  1 12:34:56 fw1 app: hello"
    event = normalize_event(parse_syslog(line, now=NOW))
    assert event.ts.tzinfo is not None


def test_message_short_truncates_to_120_chars():
    long_msg = "x" * 300
    line = f"<166>Jan  1 12:34:56 fw1 app: {long_msg}"
    event = normalize_event(parse_syslog(line, now=NOW))
    assert len(event.extras["message_short"]) == 120


def test_field_dict_drops_none_values():
    line = "<166>Jan  1 12:34:56 fw1 app: hello"
    event = normalize_event(parse_syslog(line, now=NOW))
    fields = event.as_field_dict()
    assert None not in fields.values()
    assert fields["host"] == "fw1"
    assert fields["app"] == "app"


def test_normalize_is_idempotent():
    line = "<166>Jan  1 12:34:56 fw1 app: hello"
    event = normalize_event(parse_syslog(line, now=NOW))
    assert normalize_event(event) is event


def test_message_kv_cannot_override_parsed_metadata_for_mappings():
    line = (
        "<166>Jan  1 12:34:56 trusted app[42]: "
        "host=evil app=spoof pid=999 severity=0 facility=0"
    )
    event = normalize_event(parse_syslog(line, now=NOW))
    fields = event.as_field_dict()

    # Keep the source values available as kv data, but the parsed syslog
    # envelope is authoritative for the canonical metadata fields.
    assert event.kv["host"] == "evil"
    assert fields["host"] == "trusted"
    assert fields["app"] == "app"
    assert fields["pid"] == "42"
    assert fields["severity"] == 6
    assert fields["facility"] == 20

    cef = convert_line(line, now=NOW, mapping={})
    assert cef.split("|")[6] == "2"
    assert "shost=trusted" in cef
    assert "shost=evil" not in cef


def test_field_names_are_case_normalized_without_losing_originals():
    line = (
        "<14>Jan  1 12:34:56 fw1 app: "
        "SRCIP=10.1.1.1 DSTPORT=443 User=alice DeviceExternalId=abc"
    )
    event = normalize_event(parse_syslog(line, now=NOW))

    assert event.kv["SRCIP"] == "10.1.1.1"
    assert event.kv["srcip"] == "10.1.1.1"
    assert event.kv["src"] == "10.1.1.1"
    assert event.kv["dpt"] == "443"
    assert event.kv["suser"] == "alice"
    assert event.kv["deviceExternalId"] == "abc"


def test_case_normalization_keeps_explicit_canonical_value():
    line = "<14>Jan  1 12:34:56 fw1 app: srcip=99.9.9.9 SRC=10.0.0.1 action=x"
    event = normalize_event(parse_syslog(line, now=NOW))

    assert event.kv["src"] == "10.0.0.1"


def test_canonical_casing_does_not_depend_on_message_order():
    # The explicitly lowercase spelling must win regardless of which spelling
    # appears first; the canonical key used to be built from whichever
    # original spelling the iteration reached first.
    for body in (
        "DEVICEEXTERNALID=old deviceexternalid=new",
        "deviceexternalid=new DEVICEEXTERNALID=old",
    ):
        event = normalize_event(
            parse_syslog(f"<14>Jan  1 12:34:56 fw1 app: {body} a=1", now=NOW)
        )
        assert event.kv["deviceExternalId"] == "new"
        assert event.kv["DEVICEEXTERNALID"] == "old"


def test_empty_envelope_ts_orig_does_not_mask_payload_value():
    # A record with no recognized envelope timestamp carries ts_orig="",
    # which must count as absent rather than overwriting a payload value.
    event = normalize_event(parse_syslog("ts_orig=device-clock foo=1 bar=2 baz=3"))
    assert event.as_field_dict()["ts_orig"] == "device-clock"


def test_parsed_ts_orig_still_wins_over_payload():
    event = normalize_event(
        parse_syslog("<166>Jan  1 12:34:56 h app: ts_orig=spoof a=1", now=NOW)
    )
    assert event.as_field_dict()["ts_orig"] == "Jan 1 12:34:56"


@pytest.mark.parametrize("line, text", [
    # sudo puts spaces before the user name
    ("2026-12-24T10:12:02.310551+00:00 web1 sudo:   deploy : TTY=pts/0 ; PWD=/srv/app ; USER=root ; COMMAND=/usr/bin/id",
     "deploy : TTY"),
    # rsyslog forwards RFC 5424 with a second space before the text
    ("<38>1 2026-12-24T10:11:11+00:00 web1 sshd 2214 - -  Failed password for root from 203.0.113.1 port 52141 ssh2",
     "Failed password"),
    ("<13>Dec 24 2026 10:11:11 web1 app: \t  started", "started"),
])
def test_the_space_in_front_of_a_message_is_left_out(line, text):
    record = convert_line(line)
    assert record.split("|")[5].startswith(text)
    assert f"|msg={text}" in record
    # The copy of the line keeps every character.
    assert record.endswith("cs1=" + line.replace("=", "\\="))
