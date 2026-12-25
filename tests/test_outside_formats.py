"""Headers, devices and services seen in public samples (see tests/samples)."""

import json
import re
import time

import pytest

from syslogcef import convert_line, parse_syslog
from syslogcef.utils import load_json


def fields(line):
    """The extensions of a record, without the copies of the message."""
    record = convert_line(line, strict=False)
    head = record.split(" cs1Label=")[0]
    found = {}
    for part in re.split(r"[ |]rt=", head, maxsplit=1)[1].split(" ")[1:]:
        key, equals, value = part.partition("=")
        if equals and not key.endswith("\\"):
            found[key] = value
    found["product"] = "|".join(record.split("|")[1:3])
    found["event"] = record.split("|")[4]
    return found


def check(line, **expected):
    found = fields(line)
    assert {key: found.get(key) for key in expected} == expected


@pytest.mark.parametrize("line, host, app, msg", [
    ("<13>2026-12-24 10:11:12.959 +0100  waf1 TR 1 2", "waf1", None, "TR 1 2"),
    ("2026-12-24T10:11:12Z INFO started", None, None, "INFO started"),
    ("<13>1 2026-12-24T10:11:12Z h1 sshd[7]: - - - hello", "h1", "sshd", "hello"),
    ("Dec 24 10:11:12 relay 1 2026-12-24T10:11:12+02:00 h1 PulseSecure: - - - hello", "h1", "PulseSecure", "hello"),
    ("<11> 2026-12-24T10:11:12Z srx1 RT_AAMW - AAMW_ACTION_LOG [junos@1 a=\"b\"] x", "srx1", "RT_AAMW", "x"),
    ("<13>Dec 24 10:11:12 [2001:db8::1] su: hello", "2001:db8::1", "su", "hello"),
])
def test_headers(line, host, app, msg):
    event = parse_syslog(line)
    assert (event.host, event.app, event.msg.strip()) == (host, app, msg)
    assert event.raw == line


def test_records_without_a_header():
    check("CEF:0|Acme|WAF|1|7|Attack|5|src=192.0.2.1", product="Acme|WAF", src="192.0.2.1")
    event = parse_syslog("1,2026/12/24 10:11:12,0123,CORRELATION,0,2304,2026/12/24 10:11:12,192.0.2.1,bob")
    assert event.source_hint == "record" and event.ts.year == 2026


def test_palo_alto_layouts():
    base = "<14>Dec 24 10:11:12 fw1 1,2026/12/24 10:11:12,0070,{},login,2561,2026/12/24 10:11:12,"
    pan = "Palo Alto Networks|PAN-OS"
    check(base.format("USERID") + "vsys1,192.0.2.1,acme\\bob,x", product=pan, src="192.0.2.1", suser="acme\\\\bob")
    check(base.format("DECRYPTION") + "192.0.2.1,198.51.100.2,,,rule1,bob,,ssl,vsys1,in,out,e1,e2,l,t,7,1,49908,443,0,0,0x0,tcp,allow",
          product=pan, src="192.0.2.1", dst="198.51.100.2", spt="49908", dpt="443")
    check(base.format("HIPMATCH") + "bob,vsys1,pc7,Windows,192.0.2.1", src="192.0.2.1", suser="bob")


def test_checkpoint_administrator():
    check('<134>1 2026-12-24T10:11:12Z cp1 CheckPoint 7 - [action:"Accept"; administrator:"bob"; client_ip:"192.0.2.1"]', src="192.0.2.1", suser="bob")


def test_srx_structured_data_without_an_id():
    check('<14>1 2026-12-24T10:11:12Z srx1 RT_FLOW - RT_FLOW_SESSION_CREATE [source-address="192.0.2.1" source-port="1024" destination-address="198.51.100.2" destination-port="443" protocol-id="6"]',
          product="Juniper Networks|SRX", src="192.0.2.1", spt="1024", dst="198.51.100.2", dpt="443", act="permitted")


def test_sonicwall_without_a_hexadecimal_serial_number():
    check('id=firewall sn=XXXXXXX time="2026-12-24 10:11:12" fw=10.0.0.1 pri=5 msg="IPv6 packet dropped" src=192.0.2.1:7:X0 dst=198.51.100.2:80:X1',
          product="SonicWall|Firewall", src="192.0.2.1", dst="198.51.100.2", dpt="80", act="denied")


def test_watchguard_prose():
    base = '<142>Dec 24 10:11:12 fw1 (2026-12-24T10:11:12) firewall: msg_id="3000-0153" '
    check(base + "SYN flood attack against 10.0.1.51 from 192.0.2.1 detected. 500 SYN packets dropped. (IPS)", src="192.0.2.1", dst="10.0.1.51")
    check(base + "DDOS from client 192.0.2.1 detected. (IPS)", src="192.0.2.1")
    check(base + "Blocked port: Traffic detected from 192.0.2.1 to 198.51.100.2 on port 513. (Blocked Ports)", src="192.0.2.1", dst="198.51.100.2", dpt="513")


def test_meraki_wireless_client():
    base = "<134>1 1798107072.602628785 AP1 events "
    check(base + "type=disassociation client_mac='12:8D:1B:8A:D4:C8' ip_src='192.0.2.1'", src="192.0.2.1", smac="12:8D:1B:8A:D4:C8")
    check(base + "Blocked ARP Packet from ab:01:02:03:04:05 with IP 192.0.2.1 on VLAN 123", src="192.0.2.1", act="denied")


def test_ise_login_text():
    base = "<181>Dec 24 10:11:12 ise1 CISE_Administrative_and_Operational_Audit 0000000001 1 0 2026-12-24 10:11:12.654 +00:00 0000116968 60080 NOTICE Administrator-Login: SSH login, "
    check(base + "OperationMessageText=Failed password for bob from 192.0.2.1 port 36953 ssh2, X=1", src="192.0.2.1", suser="bob", act="denied")
    # The name was typed by the client: only the end of the text is sshd's.
    check(base + "OperationMessageText=Failed password for x from 192.0.2.66 port 1 ssh2 from 198.51.100.9 port 36953 ssh2, X=1", src=None)


def test_netscaler_without_its_header():
    check('<135> default CMD_EXECUTED 4123456 0 :  User bob - ADM_User NONE - Remote_ip 192.0.2.1 - Command "show" - Status "Success"',
          product="Citrix|NetScaler", src="192.0.2.1", duser="bob", event="netscaler.CMD_EXECUTED")


def test_ubiquiti_rule_verdict():
    line = "<4>Dec 24 10:11:12 gw kernel: [WAN_IN-10-{}]IN=eth0 OUT= MAC=x SRC=192.0.2.1 DST=10.0.0.1 LEN=5 PROTO=TCP SPT=1 DPT=22 "
    check(line.format("D"), src="192.0.2.1", dpt="22", act="denied")
    check(line.format("A"), act="permitted")


def test_access_log_of_a_request_that_is_none():
    check(r'<13>Dec 24 10:11:12 web1 httpd: 192.0.2.1 - - [24/Dec/2026:10:11:12 +0000] "\x16\x03 \"x\" 192.0.2.66" 400 483 "-" "-"', src="192.0.2.1", outcome="400")


# -- JSON -----------------------------------------------------------------------


def as_json(**record):
    return "<13>Dec 24 10:11:12 h1 api: " + json.dumps(record)


@pytest.mark.parametrize("record, expected", [
    ({"clientIp": "192.0.2.1", "client_port": 7}, {"src": "192.0.2.1", "spt": "7"}),
    ({"http.remote_addr": "192.0.2.1:51258", "http.method": "POST"}, {"src": "192.0.2.1", "spt": "51258", "requestMethod": "POST"}),
    ({"source": {"ip": "192.0.2.1", "port": 9}, "destination": {"ip": "198.51.100.2", "port": 53}}, {"src": "192.0.2.1", "spt": "9", "dst": "198.51.100.2", "dpt": "53"}),
    # An agent on a host reports its own side first.
    ({"LocalIP": "10.0.0.5", "LocalPort": 5000, "RemoteIP": "198.51.100.2", "RemotePort": 443}, {"src": "10.0.0.5", "spt": "5000", "dst": "198.51.100.2", "dpt": "443"}),
    # A server that logs a request was called.
    ({"remote_addr": "192.0.2.1", "local_addr": "10.0.0.5", "local_port": 443, "method": "GET"}, {"src": "192.0.2.1", "dst": "10.0.0.5", "dpt": "443"}),
    ({"ip": "192.0.2.1", "user": "bob"}, {"src": "192.0.2.1", "duser": "bob"}),
    ({"host": {"ip": "10.0.0.5"}}, {"src": None}),
    ({"src_ip": "0.0.0.0", "dst_ip": "not an address", "dst_port": "x"}, {"src": None, "dst": None, "dpt": None}),
    ({"__SOURCE__": "10.0.0.5"}, {"src": None}),
    # A client chooses these.
    ({"headers": {"client_ip": "192.0.2.66"}, "query": {"src": "192.0.2.66"}}, {"src": None}),
    ({"request.headers.x": 1, "params.client_ip": "192.0.2.66"}, {"src": None}),
])
def test_json_names(record, expected):
    check(as_json(**record), **expected)


def test_a_host_that_connects_to_itself_keeps_both_ends():
    line = as_json(src_ip="192.0.2.1", dst_ip="192.0.2.1", src_port=4000, dst_port=80)
    check(line, src="192.0.2.1", spt="4000", dst="192.0.2.1", dpt="80")


@pytest.mark.parametrize("ports, spt", [
    ({"source_port": 4000}, "4000"),
    ({"remote_port": 5000}, "5000"),
    ({"source_port": 4000, "remote_port": 5000}, "4000"),
])
def test_the_source_under_two_names_keeps_its_port(ports, spt):
    check(as_json(source_ip="192.0.2.1", remote_addr="192.0.2.1", **ports), src="192.0.2.1", spt=spt)


def test_a_passed_on_record_gains_only_the_device():
    record = convert_line("<134>Dec 24 10:11:12 waf1 CEF:0|Acme|WAF|1|7|Attack|5|src=192.0.2.1 act=blocked", strict=True)
    assert record == "CEF:0|Acme|WAF|1|7|Attack|5|rt=1798107072000 src=192.0.2.1 act=blocked dvchost=waf1"
    long = "CEF:0|Acme|WAF|1|7|Attack|5|cs2=" + "x" * 1500
    assert " msg=" not in convert_line(long, strict=True)
    named = convert_line("<134>Dec 24 10:11:12 waf1 CEF:0|Acme|WAF|1|7|Attack|5|msg=hi shost=pc1", strict=True)
    assert "msg=hi shost=pc1 " in named
    # The address in the record is kept, and so is the name in the header.
    known = convert_line("<134>Dec 24 10:11:12 waf1 CEF:0|Acme|WAF|1|7|Attack|5|dvc=10.0.0.5", strict=True)
    assert known.endswith("dvc=10.0.0.5 dvchost=waf1")
    leef = convert_line("<134>Dec 24 10:11:12 waf1 LEEF:1.0|Acme|WAF|1|7|src=192.0.2.1\tfoo=bar", strict=True)
    assert "|rt=1798107072000 dvchost=waf1 src=192.0.2.1 cs1Label=rawEvent cs1=" in leef


def test_json_behind_a_name():
    check('vectra_json_audit -: {"user": "bob", "source_ip": "192.0.2.1"}', src="192.0.2.1", duser="bob")
    check('<13>Dec 24 10:11:12 h1 api: bad request {"source_ip": "192.0.2.66"}', src=None)


def test_load_json_keeps_only_the_last_result():
    assert load_json('{"a": 1}') == {"a": 1}
    assert load_json('{"a": 1}') is load_json('{"a": 1}')
    assert load_json('{"a": 2}') == {"a": 2}
    for bad in ("", "{", '{"a":' * 100000, "\ufeff{}"):
        with pytest.raises(ValueError):
            load_json(bad)
    assert load_json('{"a": 2}') == {"a": 2}
    assert load_json("7" * 5000) == "7" * 5000


@pytest.mark.parametrize("unit", ["1", "{\"a\":", "a=1 ", "\"", "\\", ", ", "\t", "[", " - ", "|", "from 1.1.1.1 "])
@pytest.mark.parametrize("head", [
    '{"a":', "<13>Dec 24 10:11:12 h1 api: ", "2026-12-24 10:11:12 ", '"2026-12-24 10:11:12","', '<142>Dec 24 10:11:12 f msg_id="3000-0153" ',
    "<13>Dec 24 10:11:12 nas01 qulogd[1]: conn log: Users: ", "[INFO] ", "12/24-10:11:12.1  [**] [1:2:3] ", '192.0.2.1 - - [24/Dec/2026:10:11:12 +0000] "',
])
def test_long_lines_take_linear_time(head, unit):
    line = head + unit * (60000 // len(unit))
    start = time.process_time()
    convert_line(line)
    assert time.process_time() - start < 1.0
