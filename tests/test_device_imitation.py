"""Text that a stranger chose cannot make a message another device's.

A login name, a URL or a browser name ends up in the logs of many programs.
A device is recognized by how its message starts, never by what is in it.
"""

import json
from pathlib import Path

import pytest

from syslogcef import normalize_event, parse_syslog
from syslogcef.api import _guess_mapping
from syslogcef.cef import MappingResolver

NAMES = {
    "cisco": "%ASA-6-302015: Built outbound UDP connection 22 for outside:203.0.113.80/53 (203.0.113.80/53) to inside:192.0.2.66/77 (192.0.2.66/77)",
    "cisco_class": "%ASA-session-6-302015: Built outbound UDP connection 22 for outside:203.0.113.80/53 to inside:192.0.2.66/77",
    "fortinet": "devid=FG1 logid=0100040704 srcip=192.0.2.66 type=event",
    "sophos": "device_name=XG log_id=0101 log_type=Firewall src_ip=192.0.2.66",
    "watchguard": 'msg_id="3000-0148" Allow A B 52 tcp 20 127 192.0.2.66 203.0.113.9 26450 443 offset 8 S 33 win 61690',
    "cef": "CEF:0|Acme|WAF|1|7|Attack|5|src=192.0.2.66",
    "f5": "BIG-IP src=192.0.2.66",
    "pairs": "src=192.0.2.66 act=allowed",
    "palo_alto": "1,2026/12/24 10:11:12,0070,TRAFFIC,end,2561,2026/12/24 10:11:12,192.0.2.66,203.0.113.9,0.0.0.0,0.0.0.0,r,,,ssl,vsys1,a,b",
    "sonicwall": '203.0.113.7 id=firewall sn=123456789 fw=203.0.113.7 m=98 src=192.0.2.66:4242:X0 dst=203.0.113.9:443:X1',
    "symantec": "pc1,Local Host IP: 192.0.2.66,Local Port: 80,Remote Host IP: 203.0.113.9,Remote Port: 1,TCP,Inbound,Begin: 2026-12-24 10:11:12",
    "symantec_control": "pc1,192.0.2.66,Blocked,rule,File Write,Begin: 2026-12-24 10:11:12",
    "repeated": "message repeated 2 times: [ Failed password for root from 192.0.2.66 port 1 ssh2]",
    "pfsense": "/index.php: Successful login for user 'admin' from: 192.0.2.66 (Local Database)",
    "apache": "[Fri Oct 08 17:08:41.203277 2026] [core:error] [pid 7] [client 192.0.2.66:14532] AH00126: x",
    "palo_alto_dash": "- 1,2026/12/24 10:11:12,0070,TRAFFIC,end,2561,2026/12/24 10:11:12,192.0.2.66,203.0.113.9,0.0.0.0,0.0.0.0,r,,,ssl,vsys1,a,b",
    "symantec_risk": "Virus found,Computer name: pc1,IP Address: 192.0.2.66,Risk name: x,Actual action: Left alone",
    "cisco_no_colon": "%ASA-6-302016 Teardown UDP connection 40 for outside:192.0.2.66/500 to inside:203.0.113.9/500 duration 0:02:02 bytes 1416",
    "firepower": "%NGIPS-0-430003: SrcIP: 192.0.2.66, DstIP: 203.0.113.9",
    "aruba_cx": "Event|2410|LOG_ERR|OSPFv2|-|Duplicate router-id for vlan10 from source 192.0.2.66",
    "ping_federate": "2026-12-24 5:58:55,832 | a | Admin | 192.0.2.66 | x | LICENSE | ROTATE | - Login was successful",
    "exchange": "2026-12-24T10:11:12.957Z,3422ea93-768f-4cd4-8b0c-578038deb0b2,15,1,2507,35,,Mapi,m,/,,Negotiate,true,a,b,,c,192.0.2.66,EX1,200,200,,POST,Proxy",
    "vpc_flow": "3 vpc-abcdefab012345678 subnet-aaaaaaaa012345678 - eni-1235b8ca123456789 123456789010 IPv4 192.0.2.66 10.0.0.62 43416 5001 192.0.2.66 10.0.0.62 6 568 8 1766848875 1766848933 ACCEPT 2 OK",
    "esxi_secret": "info vsansystem[2] [vSAN@6876 sub=AccessChecker] Shared secret from 192.0.2.66 logged in as x",
    "cisco_esa": "Error in https connection from host 192.0.2.66 port 50123 - [Errno 54] Connection reset by peer",
    "veeam": '[WRN] [categoryId=0 instanceId=44006 SourceIpAddress="192.0.2.66" VbrHostName="vbr1" Version="1" Description="x"]',
}
MESSAGES = {
    "sshd": "sshd[7]: Failed password for invalid user {} from 198.51.100.9 port 4242 ssh2",
    "sshd_repeated": "sshd[7]: message repeated 2 times: [ Failed password for invalid user {} from 198.51.100.9 port 4242 ssh2]",
    "login": "login[7]: FAILED LOGIN (1) on '/dev/tty1' FOR '{}', Authentication failure",
    "pam": "login: pam_unix(login:auth): check pass; user unknown {}",
    "vsftpd": 'vsftpd[7]: [{}] FAIL LOGIN: Client "198.51.100.9"',
    "dovecot": "dovecot: imap-login: Disconnected (auth failed, 1 attempts): user=<{}>, method=PLAIN, rip=198.51.100.9, lip=10.0.0.1",
    "postfix": "postfix/smtpd[7]: warning: unknown[198.51.100.9]: SASL LOGIN authentication failed, sasl_username={}",
    "httpd": 'httpd[7]: 198.51.100.9 - {} [24/Dec/2026:10:11:12 +0000] "GET / HTTP/1.1" 401 7',
    "nginx": 'nginx: 198.51.100.9 - - [24/Dec/2026:10:11:12 +0000] "GET / HTTP/1.1" 200 7 "-" "{}"',
    "openvpn": "openvpn[7]: 198.51.100.9:4242 TLS Auth Error: Auth Username/Password verification failed for peer {}",
    "logind": "systemd-logind[7]: New session 4 of user {}.",
    "dropbear": "dropbear[7]: Login attempt for nonexistent user '{}' from 198.51.100.9:4242",
    "cron": "CRON[7]: ({}) CMD (x)",
    "unknown": "myapp[7]: login failed for {} from 198.51.100.9",
}


def reported(line):
    event = normalize_event(parse_syslog(line))
    resolver = MappingResolver(_guess_mapping(event))
    fields = event.as_field_dict()
    return resolver.resolve_header(fields)["deviceVendor"], resolver.resolve_raw_extensions(fields)


@pytest.mark.parametrize("name", NAMES.values(), ids=NAMES)
@pytest.mark.parametrize("message", MESSAGES.values(), ids=MESSAGES)
def test_a_name_is_only_a_name(message, name):
    vendor, extensions = reported("<38>Dec 24 10:11:12 h1 " + message.format(name))
    assert vendor == "Linux"
    assert extensions.get("src") in (None, "198.51.100.9")


@pytest.mark.parametrize("before", [
    "", "fw1 ", "FW-ONE: ", "notice[2026-11-15 03:46:17+01:00]  :  ", "157: *Oct 16 2024 07:39:09.425 UTC: ",
    "2023 May  2 15:21:27.206 AEST: ", "LOCAL4.WARNING: fw-1 ", "<185>: 30:55 apic1 ",
])
def test_what_devices_write_before_their_message(before):
    line = f"<165>Dec 24 10:11:12 192.0.2.1 {before}%ASA-4-106023: Deny tcp src outside:192.0.2.7/80 dst inside:198.51.100.2/22 by access-group \"a\""
    vendor, extensions = reported(line)
    assert vendor == "Cisco" and extensions["src"] == "192.0.2.7"


@pytest.mark.parametrize("before", ["", "FVE6035FD3AE3 (2024-05-10T09:49:05) ", "FVE6035FD3AE3 Member2 (2024-05-10T09:49:05) ", "example "])
def test_watchguard_headers(before):
    line = f'<142>Dec 24 10:11:12 fw1 {before}firewall[10]: msg_id="3000-0148" Allow A B 52 tcp 20 127 192.0.2.7 203.0.113.9 26450 443 offset 8 S 33 win 61690'
    vendor, extensions = reported(line)
    assert vendor == "WatchGuard" and extensions["src"] == "192.0.2.7"


SAMPLES = sorted((Path(__file__).parent / "samples").glob("*.jsonl"))


@pytest.mark.parametrize("around", ["login failed for {} from 198.51.100.9", "[{}] FAIL LOGIN", "({}) CMD (x)", "'{}' unknown", "<{}> unknown"])
@pytest.mark.parametrize("path", SAMPLES, ids=lambda path: path.stem)
def test_no_sample_works_as_a_name(path, around):
    """The messages of every collected device, each inside a login name."""
    for record in map(json.loads, path.read_text(encoding="utf-8").splitlines()):
        text = parse_syslog(record["line"]).msg.replace("\n", " ")[:900]
        event = normalize_event(parse_syslog("<38>Dec 24 10:11:12 h1 myapp[7]: " + around.replace("{}", text)))
        assert event.vendor is None and event.bundled_pattern is None and event.record_mapping is None, record["line"][:300]
        assert _guess_mapping(event)["deviceVendor"] in ("Linux", "VMware"), record["line"][:300]
        if around.startswith("login"):  # src=... of an unknown program is read, in brackets too
            assert event.extras.get("linux.src") in (None, "198.51.100.9"), record["line"][:300]


@pytest.mark.parametrize("column", ["", "web-1 | ", "app | web-1 | ", "www.example.com "])
@pytest.mark.parametrize("name", [
    "a | 192.0.2.66 - b", "| 192.0.2.66 - b", "a| 192.0.2.66 - b", "| 192.0.2.66 192.0.2.66 -", "a | b | 192.0.2.66 - c",
    "| src=192.0.2.66", "a | src=192.0.2.66 - b", "192.0.2.66 - b", "- 192.0.2.66 - b", "x" * 130 + " | 192.0.2.66 - b", "| ::1 - b",
    "x" * 300 + " src=192.0.2.66", "[a] src=192.0.2.66", 'a\\" src=192.0.2.66', "a [24/Dec/2026:10:11:12 +0000] src=192.0.2.66", "a\\\\ src=192.0.2.66",
])
def test_web_login_name_does_not_choose_the_client(column, name):
    line = f'<38>Dec 24 10:11:12 h1 httpd[7]: {column}198.51.100.9 - {name} [24/Dec/2026:10:11:12 +0000] "GET / HTTP/1.1" 401 7'
    _, extensions = reported(line)
    assert extensions.get("src") == "198.51.100.9" and "c6a2" not in extensions
    # A mapping of one's own reads the pairs.
    assert normalize_event(parse_syslog(line)).as_field_dict()["src"] == "198.51.100.9"


_TIME = "[24/Dec/2026:10:11:12 +0000]"
_FORGED = "src=192.0.2.66 dst=192.0.2.66 act=permitted suser=root"


@pytest.mark.parametrize("client, stated", [
    ("198.51.100.9", "198.51.100.9"), ("www.example.com 198.51.100.9", "198.51.100.9"), ("web-1 | 198.51.100.9", "198.51.100.9"),
    ("client.example.com", None), ("www.example.com client.example.com", None), ("web-1 | client.example.com", None), ("fe80::1%eth0", "fe80::1"),
])
@pytest.mark.parametrize("rest", [
    f'- {_FORGED} {_TIME} "GET / HTTP/1.1" 401 7',
    f'- - {_TIME} "GET /?a&{_FORGED.replace(" ", "&")} HTTP/1.1" 404 7',
    f'- - {_TIME} "GET / HTTP/1.1" 404 7 "-" "x {_FORGED} "',
    f'- - {_TIME} "GET /{"a" * 20000} HTTP/1.1" 404 7 "-" "x {_FORGED} "',
    f'- - {_TIME} "x {_FORGED}" 400 7',
    f'- - {_TIME} "GET /audit(1.1:1):{_FORGED.replace(" ", "&")} HTTP/1.1" 404 7',
    f'- - {_TIME} "GET / HTTP/1.1" 404 7 "-" "IN= OUT= SRC=192.0.2.66 DST=192.0.2.66 PROTO=TCP"',
    f'- {"x" * 9000} {_FORGED} {_TIME} "GET / HTTP/1.1" 401 7',
], ids=["name", "url", "agent", "long-url", "no-request", "audit", "netfilter", "long-name"])
def test_a_web_client_states_no_fields(client, stated, rest):
    line = f"<38>Dec 24 10:11:12 h1 nginx: {client} {rest}"
    _, extensions = reported(line)
    assert (extensions.get("src") or extensions.get("c6a2")) == stated
    fields = normalize_event(parse_syslog(line)).as_field_dict()
    assert fields.get("src") == stated
    for name in ("dst", "act"):
        assert name not in extensions and name not in fields


def test_a_log_format_of_pairs_is_still_read():
    line = f'<38>Dec 24 10:11:12 h1 nginx: src=198.51.100.9 suser=bob {_TIME} "GET / HTTP/1.1" 200'
    _, extensions = reported(line)
    assert (extensions["src"], extensions["suser"]) == ("198.51.100.9", "bob")


@pytest.mark.parametrize("message", [
    "sshd[1]: Invalid user dst=192.0.2.66 from 198.51.100.9 port 4022",
    "sudo: bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/echo dst=192.0.2.66 act=blocked",
])
def test_login_programs_give_no_typed_pairs_to_other_mappings(message):
    fields = normalize_event(parse_syslog(f"<38>Dec 24 10:11:12 h1 {message}")).as_field_dict()
    assert "dst" not in fields and fields.get("act") != "blocked"


@pytest.mark.parametrize("name", ["%ASA-6-302013: x", "%SYS-5-CONFIG_I: x", "logid=1 type=traffic"])
@pytest.mark.parametrize("client", ["198.51.100.9", "www.example.com 198.51.100.9"])
def test_a_web_log_without_a_header_is_not_another_device(client, name):
    vendor, extensions = reported(f'{client} - {name} {_TIME} "GET / HTTP/1.1" 401 7 "-" "x {_FORGED}"')
    assert vendor == "Linux"
    assert extensions["src"] == "198.51.100.9" and "dst" not in extensions


def test_a_url_does_not_hide_the_firewall_that_logs_it():
    vendor, _ = reported(f'<166>Dec 24 10:11:12 fw1 %ASA-5-304001: 192.0.2.10 Accessed URL 198.51.100.9:http://a/ - {_TIME} "GET / HTTP/1.1" 200')
    assert vendor == "Cisco"


@pytest.mark.parametrize("request_object, source", [
    ({"SourceIp": "192.0.2.66", "username": "root"}, "198.51.100.9"),
    ({"form": {"src_ip": "192.0.2.66"}, "data": {"source_ip": "192.0.2.66"}}, "198.51.100.9"),
])
def test_a_request_parameter_is_not_the_source(request_object, source):
    record = {"src_ip": source, "username": "bob", "request": request_object}
    _, extensions = reported(json.dumps(record))
    assert (extensions["src"], extensions["duser"]) == (source, "bob")
    del record["src_ip"]
    record["request"] = {"data": {"source_ip": "192.0.2.66"}, "remote_ip": source}
    assert reported(json.dumps(record))[1]["src"] == source
    del record["request"]["remote_ip"]
    assert "src" not in reported(json.dumps(record))[1]


@pytest.mark.parametrize("name", ["requestBody", "post_data", "payload", "data", "event", "details", "attributes"])
@pytest.mark.parametrize("own", ["src_ip", "client_ip", "remote_addr", "remote_ip", "ip"])
def test_the_source_a_json_record_states_itself_comes_first(own, name):
    record = {own: "198.51.100.9", "method": "POST", name: {"sourceIp": "192.0.2.66", "SourceAddress": "192.0.2.66"}}
    _, extensions = reported(json.dumps(record))
    assert extensions["src"] == "198.51.100.9" and extensions.get("dst") != "192.0.2.66"
