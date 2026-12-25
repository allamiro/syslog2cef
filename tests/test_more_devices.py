"""Wording and layouts of devices that used to lose the source address."""

import re

import pytest

from syslogcef import convert_line, parse_syslog
from syslogcef.custom import isolated_patterns, load_patterns

WATCHGUARD = "<142>Dec 24 10:11:12 fw1 FVE1 (2026-12-24T10:11:12) sessiond[7]: msg_id=\"%s\" %s"
FORTIGATE = '<189>date=2026-12-24 time=10:11:12 devname="fgt1" devid="FG1" logid="0101037127" type="event" subtype="vpn" vd="root" '
ASA = "<166>Dec 24 10:11:12 fw1 %%ASA-6-%s: %s"


def fields(line):
    head = convert_line(line).split(" cs1Label=")[0]
    found = dict(re.findall(r"(?<=[ |])(src|spt|dst|dpt|act|suser|duser|c6a2|c6a3)=(\S+)", head))
    found["vendor"] = head.split("|")[1]
    return found


@pytest.mark.parametrize("line, expected", [
    (WATCHGUARD % ("3000-0169", "IP spoofing: Traffic detected from 192.0.2.1 to 198.51.100.2. (Policy)"), {"src": "192.0.2.1", "dst": "198.51.100.2"}),
    (WATCHGUARD % ("021A-0009", "IKEv2 IKE_AUTH exchange from 192.0.2.1:500 to 198.51.100.2:500 failed. Reason=x"), {"src": "192.0.2.1", "spt": "500", "dst": "198.51.100.2", "dpt": "500"}),
    (WATCHGUARD % ("0208-0001", "BOVPN phase-1 completed successfully as initiator for 'g' gateway endpoint. localgw:192.0.2.1:500 remotegw:198.51.100.2:4500 SA ID:0x9"), {"src": "192.0.2.1", "spt": "500", "dst": "198.51.100.2", "dpt": "4500"}),
    (WATCHGUARD % ("021A-0017", "IKEv2 IKE SA established successfully as responder for 'g' gateway endpoint. local-gw:192.0.2.1:500 remote-gw:198.51.100.2:4500 SA ID:0x9."), {"src": "198.51.100.2", "spt": "4500", "dst": "192.0.2.1", "dpt": "500"}),
    (WATCHGUARD % ("3E00-0002", "SSL VPN user alice@Firebox-DB from 192.0.2.1 logged in assigned virtual IP is 198.51.100.2"), {"src": "192.0.2.1", "suser": "alice@Firebox-DB", "act": "permitted"}),
    (WATCHGUARD % ("2500-0000", "Mobile VPN with SSL user alice logged in. Virtual IP address is 198.51.100.2. Real IP address is 192.0.2.1."), {"src": "192.0.2.1", "suser": "alice", "act": "permitted"}),
    (WATCHGUARD % ("1100-0005", "Authentication of Firewall user [bob@RADIUS] from 192.0.2.1 was rejected, received an Access-Reject response from the RADIUS server"), {"src": "192.0.2.1", "suser": "bob@RADIUS", "act": "denied"}),
    (WATCHGUARD % ("3001-1001", "Temporarily blocking host 192.0.2.1 (reason = x)"), {"src": "192.0.2.1"}),
    (FORTIGATE + "action=\"negotiate\" remip=192.0.2.1 locip=198.51.100.2 remport=500 locport=4500", {"src": "192.0.2.1", "spt": "500", "dst": "198.51.100.2", "dpt": "4500"}),
    (FORTIGATE + 'user="admin" ui="ssh(192.0.2.1)" action="login"', {"src": "192.0.2.1"}),
    (FORTIGATE + 'srcip=192.0.2.9 ui="ssh(192.0.2.1)" remip=192.0.2.2 action="login"', {"src": "192.0.2.9"}),
    ('<30>device="SFW" date=2026-12-24 time=10:11:12 device_name="XG1" device_id=C1 log_id=086304418010 log_type="ATP" log_subtype="Drop" src_port=22623 dst_port=80 sourceip=192.0.2.1 destinationip=198.51.100.2', {"vendor": "Sophos", "src": "192.0.2.1", "spt": "22623", "dst": "198.51.100.2", "dpt": "80"}),
    (ASA % ("315011", 'SSH session from 192.0.2.1 on interface inside for user "bob" terminated normally'), {"src": "192.0.2.1", "duser": "bob"}),
    (ASA % ("725002", "Device completed SSL handshake with client inside:192.0.2.1/52591"), {"src": "192.0.2.1", "spt": "52591"}),
    (ASA % ("106016", "Deny IP spoof from (192.0.2.1) to 198.51.100.2 on interface outside"), {"src": "192.0.2.1", "dst": "198.51.100.2", "act": "denied"}),
    (ASA % ("750002", "Local:198.51.100.2:500 Remote:vpn.example.com:4500 Username:bob Received a IKE_INIT_SA request"), {"dst": "198.51.100.2", "dpt": "500", "spt": "4500", "duser": "bob"}),
    (ASA % ("716059", "Group <G> User IP <192.0.2.1> AnyConnect session resumed connection from IP <192.0.2.7>."), {"src": "192.0.2.7"}),
    ('<14>1 2026-12-24T10:11:12Z srx1 RT_FLOW - RT_FLOW_SESSION_CLOSE [reason="TCP RST" source-address="192.0.2.1" source-port="38128" destination-address="198.51.100.2" destination-port="443"]', {"vendor": "Juniper Networks", "src": "192.0.2.1", "dst": "198.51.100.2", "dpt": "443"}),
    ("<14>Dec 24 10:11:12 esa1 events: CEF:0|Cisco|ESA|14|LOG|Event|5|sourceAddress=192.0.2.1 destinationPort=25 act=DELIVERED", {"vendor": "Cisco", "src": "192.0.2.1", "dpt": "25", "act": "DELIVERED"}),
    ('{"ipSource":"192.0.2.1","ipDestination":"198.51.100.2","blocked":true}', {"src": "192.0.2.1", "dst": "198.51.100.2"}),
    ("1798107072: New client connected from 2001:db8::5:43985 as gw (p5, c1, k60).", {"vendor": "Eclipse", "c6a2": "2001:db8::5", "spt": "43985"}),
    ("1798107072: New client connected from 2001:db8::5:1883 as gw (p5, c1, k60).", {"c6a2": "2001:db8::5", "spt": "1883"}),
    ("1798107072: New client connected from 2001:db8:1:2:3:4:5:6:80 as gw (p5, c1, k60).", {"c6a2": "2001:db8:1:2:3:4:5:6", "spt": "80"}),
    ("1798107072: New client connected from 2001:db8:1:2:3:4:5:1883 as gw (p5, c1, k60).", {"c6a2": "2001:db8:1:2:3:4:5:1883", "spt": None}),
    ("1798107072: New client connected from ::ffff:192.0.2.24:43985 as gw (p5, c1, k30).", {"vendor": "Eclipse", "c6a2": "::ffff:192.0.2.24", "spt": "43985"}),
    ("1798107072: New connection from ::ffff:192.0.2.24:80 on port 1883.", {"c6a2": "::ffff:192.0.2.24", "spt": "80", "dpt": "1883"}),
    ("1798107072: New connection from 2001:db8::5:1024 on port 1883.", {"c6a2": "2001:db8::5", "spt": "1024", "dpt": "1883"}),
    ("1798107072: New client connected from 2001:db8::5 as gw (p5, c1, k60).", {"vendor": "Eclipse", "c6a2": "2001:db8::5"}),
])
def test_addresses(line, expected):
    found = fields(line)
    assert {key: found.get(key) for key in expected} == expected


@pytest.mark.parametrize("message", [
    "Management user x from 192.0.2.66 logged in from 192.0.2.1 log in attempt was rejected.",
    "Authentication of Firewall user [x] from 192.0.2.66 was accepted [y@R] from 192.0.2.1 was rejected, bad password",
    "Mobile VPN with SSL user x from 192.0.2.66 logged in logged in. Virtual IP address is 198.51.100.2. Real IP address is 192.0.2.1.",
])
def test_watchguard_name_that_holds_an_address(message):
    found = fields(WATCHGUARD % ("3E00-0003", message))
    assert found["vendor"] == "WatchGuard"
    assert not {"src", "act", "suser"} & found.keys()


def test_word_before_a_load_balancer_line():
    line = 'user %s 192.0.2.39:2817 10.0.0.1:80 0.1 0.1 0.1 200 200 0 29 "GET http://www.example.com:80/ HTTP/1.1"' % "2026-12-24T10:11:12.945958Z my-elb"
    assert fields(f"<13>Dec 24 10:11:12 h1 app[7]: {line}")["vendor"] == "Linux"
    assert fields(f"<13>Dec 24 10:11:12 h1 app[7]: {line.replace('user', 'https')}")["vendor"] == "AWS"


@pytest.mark.parametrize("header, host, app, pid", [
    ("VLT01 ", "VLT01", None, None), ("VLT01 vault ", "VLT01", "vault", None), ("VLT01 vault 7 ", "VLT01", "vault", "7"),
    ("- ", None, None, None), ("VLT01 vault 7 - ", "VLT01", "vault", "7"), ("VLT01 vault 7 - - ", "VLT01", "vault", "7"),
])
@pytest.mark.parametrize("body", ['{"a":"b"}', '{"a": "b c", "d": {"e": 1}}', '{ "a": 1 }'])
def test_json_in_place_of_header_fields(header, host, app, pid, body):
    event = parse_syslog(f"<13>1 2026-12-24T10:11:12Z {header}{body}")
    assert (event.host, event.app, event.pid, event.msg) == (host, app, pid, body)


def test_regex_reads_what_stands_before_the_json(tmp_path):
    path = tmp_path / "acme.json"
    path.write_text(r"""{"patterns": [{"name": "acme", "match": "msg", "regex": "^acme event (?P<kind>\\w+): (?=\\{)", "format": "json",
        "fields": {"src": "from.ip"}, "vendor": "Acme", "product": "Door"}]}""")
    with isolated_patterns():
        load_patterns(path)
        assert fields('<13>Dec 24 10:11:12 h1 acme event door: {"from": {"ip": "192.0.2.1"}}') == {"vendor": "Acme", "src": "192.0.2.1"}
        assert fields('<13>Dec 24 10:11:12 h1 acme event door: {"from": broken')["vendor"] == "Linux"


@pytest.mark.parametrize("space", ["", " ", "\t "])
def test_regex_that_reads_into_the_json(tmp_path, space):
    path = tmp_path / "acme.json"
    path.write_text(r"""{"patterns": [{"name": "acme", "match": "msg", "regex": "^\\s*\\{\"kind\":\"acme\"", "format": "json",
        "fields": {"src": "source_ip"}, "vendor": "Acme", "product": "Door"}]}""")
    with isolated_patterns():
        load_patterns(path)
        assert fields(space + '{"kind":"acme","source_ip":"192.0.2.1"}') == {"vendor": "Acme", "src": "192.0.2.1"}
