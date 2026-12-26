"""Administrator logins of Juniper NetScreen: which address is reported, and as what."""
import re

import pytest

from syslogcef import convert_line

LINE = '<133>fw1: NetScreen device_id=fw1  [Root]system-warning-00515: Admin user "alice" {}'


def fields(text):
    head = convert_line(LINE.format(text)).split(" cs1Label=")[0]
    return dict(re.findall(r" (src|spt|dst|dpt|c6a2|c6a3|act|duser)=(\S+)", head))


@pytest.mark.parametrize("address, key", [("198.51.100.8", "dst"), ("2001:db8::1", "c6a3")])
@pytest.mark.parametrize("verdict, act", [("rejected", "denied"), ("accepted", "permitted")])
def test_the_radius_server_is_not_the_source(address, key, verdict, act):
    assert fields(f"has been {verdict} via the Radius server at {address}") == {key: address, "act": act, "duser": "alice"}


@pytest.mark.parametrize("address, expected", [
    ("192.0.2.30:2883", {"src": "192.0.2.30", "spt": "2883"}),
    ("192.0.2.30", {"src": "192.0.2.30"}),
    ("::ffff:192.0.2.30:2883", {"src": "192.0.2.30", "spt": "2883"}),
    ("2001:db8::1", {"c6a2": "2001:db8::1"}),
    ("2001:db8:0:0:0:0:0:1:2883", {"c6a2": "2001:db8:0:0:0:0:0:1", "spt": "2883"}),
    # The last part is a port or belongs to the address: neither is reported.
    ("2001:db8::1:2883", {}),
])
@pytest.mark.parametrize("end", ["", ".", " (2026-12-24 10:11:12)"])
def test_a_port_is_not_taken_from_an_ipv6_address(address, expected, end):
    found = fields(f"logged in for Web(https) management (port 443) from {address}{end}")
    assert found == {**expected, "act": "permitted", "duser": "alice"}
