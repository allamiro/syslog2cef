"""Palo Alto, Juniper SRX, pfSense/OPNsense and Check Point messages.

The lines are built from the field lists the vendors document, with
documentation addresses.
"""

from __future__ import annotations

import json
import time

import pytest

from syslogcef import convert_line, normalize_event, parse_syslog
from syslogcef.api import _guess_mapping
from syslogcef.cef import MappingResolver
from syslogcef.custom import clear_patterns, load_patterns

PAN_HEAD = "<14>Jan 15 10:20:30 PA-220 "
PAN = (
    "1,2024/01/15 10:20:30,0128,{type},{subtype},2305,2024/01/15 10:20:30,{src},{dst},{nat},{dst},Web rule,corp\\bob,,"
    "web-browsing,vsys1,trust,untrust,ethernet1/2,ethernet1/1,default,2024/01/15 10:20:30,1234,1,51234,443,{natport},443,"
    "0x400019,tcp,{rest}"
)
TRAFFIC_REST = "allow,220,70,150,2,2024/01/15 10:20:00,0,any,0,98,0x0,US,US,0,1,1,aged-out,0"


def pan(type="TRAFFIC", subtype="end", src="192.0.2.10", dst="198.51.100.7", nat="203.0.113.2", natport="60123", rest=TRAFFIC_REST):
    return PAN_HEAD + PAN.format(**locals())


def srx(msgid, pairs, app="RT_FLOW"):
    return f"<14>1 2024-01-15T10:20:30.123Z srx1 {app} - {msgid} [junos@2636.1.1.1.2.40 {pairs}] text"


SRX_FLOW = (
    'source-address="192.0.2.10" source-port="54321" destination-address="198.51.100.7" destination-port="443" '
    'service-name="junos-https" nat-source-address="{nat}" nat-source-port="{natport}" '
    'nat-destination-address="198.51.100.7" nat-destination-port="443" protocol-id="6" policy-name="allow-out" '
    'source-zone-name="trust" destination-zone-name="untrust" session-id-32="77" username="{user}" '
    'application="UNKNOWN" packet-incoming-interface="ge-0/0/1.0"'
)


def pf(csv, app="filterlog[1234]"):
    return f"<134>Jan 15 10:20:30 fw1 {app}: {csv}"


def checkpoint(pairs):
    return f"<134>1 2024-01-15T10:20:30Z gw1 CheckPoint 8363 - [{pairs}]"


CP_DROP = (
    'action:"Drop"; flags:"425984"; ifdir:"inbound"; ifname:"eth0"; origin:"192.0.2.1"; dst:"198.51.100.7"; '
    'proto:"6"; rule_name:"Cleanup"; s_port:"50000"; service:"445"; service_id:"microsoft-ds"; src:"192.0.2.10"; '
    'product:"VPN-1 & FireWall-1"; xlatesrc:"{nat}"; xlatesport:"0"; xlatedst:"0.0.0.0"; xlatedport:"0"'
)


def convert(line):
    """``(header fields, extensions)``; the line must also pass --strict."""
    header = convert_line(line, strict=True).split("|")[1:6]
    event = normalize_event(parse_syslog(line))
    return header, MappingResolver(_guess_mapping(event)).resolve_raw_extensions(event.as_field_dict())


def check(line, header, expected, absent=()):
    actual_header, ext = convert(line)
    assert [actual_header[0], actual_header[1], *actual_header[3:]] == header
    assert {key: ext.get(key) for key in expected} == expected
    assert not [key for key in absent if key in ext]


NAT = ("sourceTranslatedAddress", "sourceTranslatedPort", "destinationTranslatedAddress", "destinationTranslatedPort")
FLOW = {"src": "192.0.2.10", "dst": "198.51.100.7"}


def test_pan_traffic():
    check(
        pan(),
        ["Palo Alto Networks", "PAN-OS", "panos.TRAFFIC.end", "TRAFFIC end"],
        {**FLOW, "spt": "51234", "dpt": "443", "proto": "TCP", "act": "allow", "app": "web-browsing", "suser": "corp\\bob",
         "out": "70", "in": "150", "reason": "aged-out", "externalId": "1234", "dvchost": "PA-220",
         "deviceInboundInterface": "ethernet1/2", "deviceOutboundInterface": "ethernet1/1",
         "sourceTranslatedAddress": "203.0.113.2", "sourceTranslatedPort": "60123",
         "cs2": "Web rule", "cs3": "trust", "cs4": "untrust"},
        absent=("destinationTranslatedAddress", "duser", "cs5Label"),
    )


def test_pan_url_with_commas_and_forged_text_stays_one_value():
    url = "evil.example/a,b?src=203.0.113.99&act=x&m=%ASA-6-302013: Built BIG-IP VMware logid=1"
    line = pan("THREAT", "url", nat="0.0.0.0", natport="0",
               rest=f'block-url,"{url}",(9999),malware,informational,client-to-server,1,0x0,US,US,0,text/html')
    check(
        line,
        ["Palo Alto Networks", "PAN-OS", "panos.THREAT.url", "THREAT url"],
        {**FLOW, "act": "block-url", "request": url, "cat": "malware", "cs5Label": "threat", "cs5": "(9999)"},
        absent=(*NAT, "fname"),
    )


def test_pan_threat_file_and_long_url():
    rest = 'reset-both,"report.exe",Eicar(39040),any,medium,server-to-client,1,0x0'
    check(pan("THREAT", "virus", rest=rest), ["Palo Alto Networks", "PAN-OS", "panos.THREAT.virus", "THREAT virus"],
          {"fname": "report.exe", "cs5": "Eicar(39040)", "act": "reset-both"}, absent=("request",))
    ext = convert(pan("THREAT", "url", rest=f'alert,"{"u" * 3000}",(9999),any,low,x'))[1]
    assert ext["request"] == "u" * 1023


def test_pan_ipv6_and_other_log_types():
    ext = convert(pan(src="2001:db8::1", dst="2001:db8::2", nat="::", natport="0"))[1]
    assert (ext["c6a2"], ext["c6a3"]) == ("2001:db8::1", "2001:db8::2")
    line = PAN_HEAD + "1,2024/01/15 10:20:30,0128,SYSTEM,auth,2305,2024/01/15 10:20:30,,auth-fail,bob,0,0,general,medium,failed"
    check(line, ["Palo Alto Networks", "PAN-OS", "panos.SYSTEM.auth", "SYSTEM auth"], {"dvchost": "PA-220"}, absent=("src", "act"))


def test_icmp_has_no_ports():
    ext = convert(pan("TRAFFIC", "drop").replace(",tcp,", ",icmp,").replace(",1234,1,", ",0,1,"))[1]
    assert ext["proto"] == "ICMP"
    assert not {"spt", "dpt", "sourceTranslatedPort", "externalId"} & set(ext)
    flow = SRX_FLOW.format(nat="192.0.2.10", natport="54321", user="bob").replace('protocol-id="6"', 'protocol-id="1"')
    assert not {"spt", "dpt"} & set(convert(srx("RT_FLOW_SESSION_DENY", flow))[1])


@pytest.mark.parametrize("cut", [60, 100, 150, 200, 250])
def test_pan_truncated_line(cut):
    assert convert(pan()[:len(PAN_HEAD) + cut])[0][0] == "Palo Alto Networks"


def test_srx_session():
    check(
        srx("RT_FLOW_SESSION_CREATE", SRX_FLOW.format(nat="203.0.113.3", natport="30000", user="N/A")),
        ["Juniper Networks", "SRX", "srx.RT_FLOW_SESSION_CREATE", "RT_FLOW_SESSION_CREATE"],
        {**FLOW, "spt": "54321", "dpt": "443", "proto": "TCP", "act": "permitted", "externalId": "77", "dvchost": "srx1",
         "sourceTranslatedAddress": "203.0.113.3", "sourceTranslatedPort": "30000", "deviceInboundInterface": "ge-0/0/1.0",
         "cs2": "allow-out", "cs3": "trust", "cs4": "untrust"},
        absent=("suser", "app", "destinationTranslatedAddress"),
    )


def test_srx_close_deny_and_no_nat():
    flow = SRX_FLOW.format(nat="192.0.2.10", natport="54321", user="bob")
    ext = convert(srx("RT_FLOW_SESSION_CLOSE", f'reason="TCP FIN" {flow} bytes-from-client="94" bytes-from-server="7"'))[1]
    assert (ext["reason"], ext["out"], ext["in"], ext["suser"]) == ("TCP FIN", "94", "7", "bob")
    assert "act" not in ext and not [key for key in NAT if key in ext]
    assert convert(srx("RT_FLOW_SESSION_DENY", flow))[1]["act"] == "denied"


def test_srx_idp_and_web_filter():
    ends = 'source-address="192.0.2.10" source-port="1" destination-address="198.51.100.7" destination-port="80" '
    ext = convert(srx("IDP_ATTACK_LOG_EVENT", ends + 'protocol-name="TCP" action="DROP" attack-name="HTTP:X" username="unknown-user" '
                      'nat-source-address="0.0.0.0" nat-source-port="0" destination-interface-name="ge-0/0/2.0"', app="RT_IDP"))[1]
    assert (ext["act"], ext["cs5"], ext["proto"], ext["deviceOutboundInterface"]) == ("DROP", "HTTP:X", "TCP", "ge-0/0/2.0")
    assert "suser" not in ext and "sourceTranslatedAddress" not in ext
    ext = convert(srx("WEBFILTER_URL_BLOCKED", ends + 'category="Gambling" reason="BY_BLACK_LIST" url="x.example" obj="/?src=203.0.113.9"', app="RT_UTM"))[1]
    assert (ext["act"], ext["request"], ext["cat"], ext["reason"], ext["src"]) == (
        "denied", "x.example", "Gambling", "BY_BLACK_LIST", "192.0.2.10")


PF_CASES = [
    ("5,,,1000000103,em0,match,block,in,4,0x0,,64,1234,0,DF,6,tcp,60,192.0.2.10,198.51.100.7,44444,22,0,S,123,,64240,,mss",
     {**FLOW, "act": "denied", "proto": "TCP", "spt": "44444", "dpt": "22", "deviceDirection": "0",
      "deviceInboundInterface": "em0", "cs2": "1000000103"}),
    ("7,,,0,igb1,match,pass,out,4,0x0,,64,1,0,none,17,udp,72,192.0.2.10,198.51.100.7,5353,53,52",
     {**FLOW, "act": "permitted", "proto": "UDP", "spt": "5353", "dpt": "53", "deviceDirection": "1",
      "deviceOutboundInterface": "igb1", "cs2": "7"}),
    ("5,,,1000000103,em0,match,block,in,6,0x00,0x00000,255,udp,17,100,2001:db8::1,2001:db8::2,5353,5354,92",
     {"c6a2": "2001:db8::1", "c6a3": "2001:db8::2", "proto": "UDP", "spt": "5353", "dpt": "5354"}),
    ("5,,,1000000103,em0,match,block,in,4,0x0,,64,1,0,none,1,icmp,84,192.0.2.10,198.51.100.7,request,1234,5",
     {**FLOW, "proto": "ICMP", "spt": None, "dpt": None}),
    ("5,,,1000000103,em0,match,block,in,4,0x0,,64,1", {"act": "denied", "src": None}),
]


@pytest.mark.parametrize("csv, expected", PF_CASES)
def test_filterlog(csv, expected):
    act = csv.split(",")[6]
    check(pf(csv), ["pfSense", "filterlog", f"filterlog.{act}", f"filterlog {act}"], {**expected, "dvchost": "fw1"})


def test_checkpoint_drop():
    check(
        checkpoint(CP_DROP.format(nat="0.0.0.0")),
        ["Check Point", "VPN-1 & FireWall-1", "checkpoint.Drop", "VPN-1 & FireWall-1 Drop"],
        {**FLOW, "spt": "50000", "dpt": "445", "proto": "TCP", "act": "Drop", "app": "microsoft-ds", "dvc": "192.0.2.1",
         "dvchost": "gw1", "deviceInboundInterface": "eth0", "cs2": "Cleanup"},
        absent=NAT,
    )
    ext = convert(checkpoint(CP_DROP.format(nat="203.0.113.4")))[1]
    assert ext["sourceTranslatedAddress"] == "203.0.113.4" and "sourceTranslatedPort" not in ext


def test_checkpoint_ipv6_gateway_is_not_put_in_dvc():
    line = checkpoint(CP_DROP.format(nat="0.0.0.0").replace('origin:"192.0.2.1"', 'origin:"2001:db8::1"'))
    assert "dvc" not in convert(line)[1]


def test_checkpoint_login_and_placeholders():
    ext = convert(checkpoint('action:"Log In"; src:"192.0.2.10"; user:" Bob (bob@example.com) "; product:"Security Gateway"; '
                             'proto:"4294967295"; service:"4294967295"; sys_message::"x"'))
    assert ext[0][3] == "checkpoint.LogIn"
    assert ext[1]["suser"] == "Bob (bob@example.com)"
    assert "proto" not in ext[1] and "dpt" not in ext[1]


def test_checkpoint_value_cannot_pose_as_a_pair():
    ext = convert(checkpoint(r'action:"Drop"; rule_name:"a \"b\"; src:\"203.0.113.99\"; x=y"; src:"192.0.2.10"; src:"192.0.2.77"'))[1]
    assert ext["src"] == "192.0.2.10"
    assert ext["cs2"] == 'a "b"; src:"203.0.113.99"; x=y'


@pytest.mark.parametrize(
    "line",
    [
        "<14>Jan 15 10:20:30 h app: 1,2024/01/15 10:20:30,x,lower,end,",
        "<14>Jan 15 10:20:30 h app: 1,2,3,TRAFFIC,end,",
        pf("not,a,packet"),
        pf(PF_CASES[0][0], app="other"),
        "<14>1 2024-01-15T10:20:30Z h RT_FLOW - X - text",
        '<14>1 2024-01-15T10:20:30Z h app - X [junos@2636 source-address="192.0.2.1"] text',
        "<134>1 2024-01-15T10:20:30Z gw1 CheckPoint 1 - plain text",
        checkpoint(""),
    ],
)
def test_other_messages_keep_the_linux_mapping(line):
    assert convert(line)[0][0] == "Linux"


def test_pattern_captures_win(tmp_path):
    file = tmp_path / "p.json"
    file.write_text('{"patterns": [{"name": "x", "match": "msg", "regex": "^5,,,(?P<rule>\\\\d+),(?P<src_ip>\\\\w+)"}]}')
    try:
        load_patterns(file)
        event = normalize_event(parse_syslog(pf(PF_CASES[0][0])))
    finally:
        clear_patterns()
    assert event.kv["src"] == "em0"  # what the user's pattern says, right or wrong
    assert event.kv["dst"] == "198.51.100.7"


@pytest.mark.parametrize("text", ["proto_name=UDP", "proto_name=" + "x" * 40])
def test_message_cannot_name_the_protocol(text):
    line = f'<134>1 2026-01-15T10:20:30Z cp1 CheckPoint 1 - [action:"Log In"; proto:"4294967295"; user:"bob {text} "]'
    assert "proto" not in convert(line)[1]
    assert " proto=" not in convert_line(line, strict=True)


@pytest.mark.parametrize("name, field", [("SRC", "src"), ("srcip", "src"), ("SRC_IP", "src"), ("externalid", "externalId")])
def test_pattern_captures_win_in_any_spelling(tmp_path, name, field):
    file = tmp_path / "p.json"
    file.write_text(json.dumps({"patterns": [{"name": "x", "match": "msg", "regex": rf"^5,,,(?P<{name}>\d+),"}]}))
    try:
        load_patterns(file)
        event = normalize_event(parse_syslog(pf(PF_CASES[0][0])))
    finally:
        clear_patterns()
    assert event.vendor == "pfsense"
    assert event.kv[field] == "1000000103"


@pytest.mark.parametrize(
    "head, unit",
    [
        (PAN_HEAD, ","), (PAN_HEAD, "1,"), (PAN_HEAD + "1,2024/01/15 10:20:30,x,THREAT,url,", ","),
        (PAN_HEAD + "1,2024/01/15 10:20:30,x,THREAT,url,", '"'), (PAN_HEAD + "1,2024/01/15 10:20:30,x,TRAFFIC,end,", "a"),
        (pf(""), ","), (pf("5,,,1,em0,match,block,in,4,"), "a,"), (checkpoint("")[:-1], 'a:"b";'),
        (checkpoint("")[:-1], "a"), (checkpoint("")[:-1], 'a:"'), (checkpoint("")[:-1] + 'a:"', "\\"),
        (srx("X", "")[:-6], 'a="b" '),
    ],
)
def test_hostile_text_stays_fast(head, unit):
    line = head + (unit * 60_000)[:60_000]
    began = time.perf_counter()
    convert_line(line)
    assert time.perf_counter() - began < 2
