"""Headers without a hostname: the program is not the host.

pfSense leaves the hostname out of its default syslog format, and PAN-OS
does when "Send HOSTNAME in Syslog" is "none".
"""

import pytest

from syslogcef import parse_syslog

PF = "5,,,1000000103,em0,match,block,in,6,0x00,0x00000,255,udp,17,100,2001:db8::1,2001:db8::2,5353,5354,92"
PAN = "1,2024/01/15 10:20:30,0128,SYSTEM,general,2305,2024/01/15 10:20:30,,general,,0,0,general,informational,x: y"


@pytest.mark.parametrize("header", ["<134>Jan 15 10:20:30 ", "Jan 15 10:20:30 ", "<134>Jan 15 2024 10:20:30 ",
                                    "<134>2024-01-15T10:20:30Z ", "2024-01-15T10:20:30Z ", "2024-01-15 10:20:30 "])
@pytest.mark.parametrize(
    "rest, app, pid, msg",
    [
        (f"filterlog[1234]: {PF}", "filterlog", "1234", PF),
        ("sshd[7]: error: kex: bad packet", "sshd", "7", "error: kex: bad packet"),
        ("php-fpm[42]: hello", "php-fpm", "42", "hello"),
        (PAN, None, None, PAN),
    ],
)
def test_program_is_not_taken_for_the_host(header, rest, app, pid, msg):
    event = parse_syslog(header + rest)
    assert (event.host, event.app, event.pid, event.msg) == (None, app, pid, msg)
    assert event.ts is not None


@pytest.mark.parametrize("header", ["<134>Jan 15 10:20:30 ", "Jan 15 10:20:30 ", "<134>2024-01-15T10:20:30Z ", "2024-01-15T10:20:30Z "])
@pytest.mark.parametrize("host", ["fw1", "fw1.example.com", "192.0.2.1", "2001:db8::1", "[2001:db8::1]"])
def test_a_host_is_still_the_host(header, host):
    event = parse_syslog(f"{header}{host} sshd[7]: hello")
    assert (event.host, event.app, event.pid, event.msg) == (host.strip("[]"), "sshd", "7", "hello")


@pytest.mark.parametrize("line, app, msg", [
    ("2025-12-31T17:37:40.493035218+01:00 stdout F sshd[7]: up", "sshd", "up"),
    ('2025-12-31T17:37:40.493035218+01:00 stderr P {"a":"b"}', None, '{"a":"b"}'),
    ("2022-12-20 12:36:54.17 Logon       Error: 18456, State: 8.", None, "Logon       Error: 18456, State: 8."),
    ("2022-12-20 12:36:54.17 spid51      Starting up.", None, "spid51      Starting up."),
])
def test_stream_or_source_is_not_taken_for_the_host(line, app, msg):
    event = parse_syslog(line)
    assert (event.host, event.app, event.msg) == (None, app, msg)


@pytest.mark.parametrize("fraction, microsecond", [("1", 100000), ("17", 170000), ("493", 493000), ("2341", 234100), ("493035218", 493035)])
def test_any_fraction_on_every_python(fraction, microsecond):
    event = parse_syslog(f"2025-12-31T17:37:40.{fraction}+01:00 gw1 sshd[7]: up")
    assert (event.host, event.ts.microsecond) == ("gw1", microsecond)
