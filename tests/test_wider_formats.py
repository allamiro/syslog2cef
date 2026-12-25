"""Formats and wordings that lost the source address, or named no device."""

import json
import logging
import re

import pytest

from syslogcef import convert_line, normalize_event, parse_syslog

HEADER = "<134>Dec 24 10:11:12 h1 "
SRC, DST = "192.0.2.1", "198.51.100.2"
MAC = "00:00:5e:00:53:01"


def fields(line):
    head = convert_line(line).split(" cs1Label=")[0]
    found = dict(re.findall(r"(?<=[ |])(src|spt|dst|dpt|act|suser|duser|smac|c6a2|c6a3|dvchost|shost|dhost|dvcpid|requestMethod)=(\S+)", head))
    found["vendor"] = head.split("|")[1]
    return found


CASES = {
    # rsyslog's short form of a repeated message
    "repeated_sshd": (HEADER + f"sshd[7]: message repeated 2 times: [ Failed password for root from {SRC} port 4242 ssh2]", {"src": SRC, "spt": "4242", "duser": "root", "act": "denied"}),
    "repeated_asa": (HEADER + f"%ASA-4-106023: message repeated 3 times: [ Deny tcp src outside:{SRC}/80 dst inside:{DST}/22 by access-group \"a\"]", {"vendor": "Cisco", "src": SRC, "dst": DST, "act": "denied"}),
    "repeated_whole_asa": (HEADER + f"message repeated 2 times: [ %ASA-4-106023: Deny tcp src outside:{SRC}/80 dst inside:{DST}/22 by access-group \"a\"]", {"vendor": "Cisco", "src": SRC, "spt": "80", "dst": DST, "dpt": "22", "act": "denied"}),
    "repeated_whole_fortigate": (HEADER + f'message repeated 2 times: [ date=2026-12-24 time=10:11:12 devname="f" devid="FG1" logid="0000000013" type="traffic" subtype="forward" srcip={SRC} dstip={DST} action="deny"]', {"vendor": "Fortinet", "src": SRC, "dst": DST}),
    "repeated_whole_sophos": (HEADER + f'message repeated 2 times: [ device="SFW" date=2026-12-24 time=10:11:12 device_name="XG1" device_id=C1 log_id=086304418010 log_type="ATP" src_ip={SRC} dst_ip={DST}]', {"vendor": "Sophos", "src": SRC, "dst": DST}),
    # sshd and PAM
    "pam_more": (HEADER + f"sshd[7]: PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost={SRC}  user=root", {"src": SRC, "duser": "root"}),
    "pam_preauth": (HEADER + f"sshd[7]: error: PAM: Authentication failure for root from {SRC} [preauth]", {"src": SRC, "duser": "root"}),
    # Cisco
    "ios_module": (HEADER + f"%SYS-SW1-6-LOGOUT: User bob has exited tty session 2({SRC})", {"vendor": "Cisco", "src": SRC}),
    "asa_313005_identity": (HEADER + f"%ASA-4-313005: No matching connection for ICMP error message: icmp src outside:{SRC}(LOCAL\\bob, 9:sgt) dst inside:{DST} (type 3, code 3) on outside interface.  Original IP payload: udp src {DST}/53 dst {SRC}/54860.", {"src": SRC, "dst": DST}),
    "asa_304001_host": (HEADER + f"%ASA-5-304001: {SRC} Accessed URL www.example.com:http://www.example.com/a", {"src": SRC}),
    "asa_338301": (HEADER + f"%ASA-4-338301: Intercepted DNS reply for domain example.com from outside:{DST}/53 to inside:{SRC}/1234, matched blacklist", {"src": DST, "dst": SRC}),
    "nexus_login": (HEADER + f"%DAEMON-3-SYSTEM_MSG: error: PAM: Authentication failure for illegal user bob from {SRC} - sshd[77]", {"vendor": "Cisco", "src": SRC, "duser": "bob", "act": "denied"}),
    "nexus_config": (HEADER + f"%VSHD-5-VSHD_SYSLOG_CONFIG_I: Configured from vty by bob on {SRC}@pts/0", {"src": SRC}),
    # Firewalls and appliances
    "pan_rfc5424": (f"<14>1 2026-12-24T10:11:12Z pa1 1,2026/12/24 10:11:12,0070,TRAFFIC,end,2561,2026/12/24 10:11:12,{SRC},{DST},0.0.0.0,0.0.0.0,rule1,,,ssl,vsys1,trust,untrust,e1,e2,fwd,2026/12/24 10:11:12,1,1,4242,443,0,0,0x0,tcp,allow,1", {"vendor": "Palo Alto Networks", "src": SRC, "spt": "4242", "dst": DST, "dpt": "443", "dvchost": "pa1"}),
    "sonicwall_relayed": (f'203.0.113.7 id=firewall sn=123456789 time="2026-12-24 10:11:12 UTC" fw=203.0.113.7 pri=6 c=1 m=98 msg="Connection Opened" src={SRC}:4242:X0 dst={DST}:443:X1 proto=tcp/https', {"vendor": "SonicWall", "src": SRC, "spt": "4242", "dst": DST, "dpt": "443", "dvchost": "203.0.113.7"}),
    "sonicwall_ipv6": ('<134>id=firewall sn=123456789 time="2026-12-24 10:11:12" fw=203.0.113.7 pri=6 c=1 m=98 msg="Connection Opened" src=:28503:WAN srcV6=2001:db8::1 dst=:443:LAN dstV6=2001:db8::2 proto=tcp/https', {"c6a2": "2001:db8::1", "spt": "28503", "c6a3": "2001:db8::2", "dpt": "443"}),
    "meraki_rogue_dhcp": (f"<134>1 1798107072.123 MS1 events Blocked DHCP Packet from {MAC} with IP {SRC} on port 3", {"vendor": "Cisco", "src": SRC, "smac": MAC, "act": "denied"}),
    "meraki_short_epoch": (f"<134>1 948136486.721741837 MX60 firewall src={SRC} dst={DST} protocol=udp sport=9562 dport=53 pattern: allow all", {"vendor": "Cisco", "src": SRC, "spt": "9562", "dst": DST, "dpt": "53", "act": "permitted", "dvchost": "MX60"}),
    "watchguard_fqdn": (f'<142>Dec 24 10:11:12 fw1 firewall[10]: msg_id="3000-0148" fqdn_dst_match="*.example.com" Allow A B 52 tcp 20 127 {SRC} {DST} 26450 443 offset 8 S 33 win 61690', {"vendor": "WatchGuard", "src": SRC, "dst": DST, "act": "permitted"}),
    "watchguard_arp": (f'<142>Dec 24 10:11:12 fw1 kernel: msg_id="3000-0148" ARP spoofing attack detected, ip={SRC}, mac={MAC}, interface=1', {"vendor": "WatchGuard", "src": SRC}),
    "sep_bare": (f"pc1,Local Host IP: {SRC},Local Port: 80,Local Host MAC: 000000000000,Remote Host IP: {DST},Remote Host Name: ,Remote Port: 4242,Remote Host MAC: 000000000000,TCP,Outbound,Begin: 2026-12-24 10:11:12,End: 2026-12-24 10:11:12,Occurrences: 1,Rule: r", {"vendor": "Symantec", "src": SRC, "dst": DST}),
    "sep_control": (f"pc1,{SRC},Blocked,[AC7] Block scripts,File Write,Begin: 2026-12-24 10:11:12,End: 2026-12-24 10:11:12,Rule: r,9552,C:/a/b.exe,0,No Module Name,C:/a/c.exe,User Name: bob,Domain Name: d,Action Type: ,File size (bytes): 7,Device ID: x", {"vendor": "Symantec", "src": SRC, "act": "denied"}),
    "netscaler_appfw": (f"<134> 12/24/2026:10:11:12 GMT ns1 0-PPE-0 : default APPFW APPFW_STARTURL 5 0 :  {SRC} 392811-PPE0 - prof Disallow Illegal URL: http://www.example.com/a <blocked>", {"vendor": "Citrix", "src": SRC, "act": "denied"}),
    "vcenter_spaced_time": (f"<14>1 2026-12-24 10:11:12.123 vc01 vcenter-server: User bob@{SRC} logged out (login time: Thursday, 24 December, 2026 10:11:12 AM, number of API invocations: 1, user agent: x)", {"vendor": "VMware", "src": SRC, "dvchost": "vc01"}),
    # Services
    "haproxy_connect": (HEADER + f"haproxy[7]: Connect from {SRC}:4242 to {DST}:80 (www/HTTP)", {"src": SRC, "spt": "4242", "dst": DST, "dpt": "80"}),
    "dhcpv6": (HEADER + "dhcpd[7]: Solicit message from fe80::1 port 546, transaction ID 0x7", {"c6a2": "fe80::1"}),
    "dnsmasq_dhcp": (HEADER + f"dnsmasq-dhcp[7]: DHCPACK(br0) {SRC} {MAC} pc1", {"src": SRC}),
    "openvpn_tls": (HEADER + f"openvpn[7]: TLS Error: cannot locate HMAC in incoming packet from [AF_INET]{SRC}:4242", {"src": SRC, "spt": "4242"}),
    "audit_crypto": (f"type=CRYPTO_KEY_USER msg=audit(1798107072.1:7): pid=7 uid=0 msg='op=destroy kind=session fp=? laddr={DST} lport=22 exe=\"/usr/sbin/sshd\" hostname=? addr={SRC} rport=4242 terminal=? res=success'", {"src": SRC, "dst": DST}),
    "haproxy_no_header": (f"haproxy[7]: {SRC}:4242 [24/Dec/2026:10:11:12.443] fnt bck/srv1 0/0/5007 212 -- 0/0/0/0/3 0/0", {"src": SRC, "spt": "4242"}),
    "access_after_columns": (HEADER + f'web[7]: 2026-12-24 10:11:12 | INFO | {SRC} - bob [24/Dec/2026:10:11:12 +0000] "GET / HTTP/1.1" 200 7', {"src": SRC, "suser": "bob"}),
    "access_without_status": (f'{SRC} - - [24/Dec/2026:10:11:12 +0000] "GET / HTTP/1.1" - - "-" "-" 27 "-" "-" 0ms', {"src": SRC, "requestMethod": "GET"}),
    "dhcpv6_lease": (HEADER + "dhcpd[7]: Reply NA: address 2001:db8::7 to client with duid 00:02 iaid = 7 valid for 7200 seconds", {"c6a2": "2001:db8::7"}),
    "dhcpv6_pool": (HEADER + "dhcpd[7]: Picking pool address 2001:db8::7", {"c6a2": "2001:db8::7"}),
    "dhcpv6_reused": (HEADER + "dhcpd[7]: Reusing lease for: 2001:db8::7, age 265 secs < 25%, sending shortened lifetimes", {"c6a2": "2001:db8::7"}),
    "audit_group": (f"type=ADD_GROUP msg=audit(1798107072.1:7): pid=7 uid=0 msg='op=adding group id=1004 exe=\"/usr/sbin/groupadd\" hostname=h addr={SRC} terminal=pts/2 res=success'", {"src": SRC}),
    "sshd_trailing_space": (HEADER + f"sshd[7]: Connection closed by authenticating user bob {SRC} port 4242 [preauth] ", {"src": SRC, "spt": "4242", "duser": "bob"}),
    # Products that were known in another layout
    "asa_without_colon": (HEADER + f"%ASA-6-302016 Teardown UDP connection 40 for outside:{SRC}/500 to inside:{DST}/500 duration 0:02:02 bytes 1416", {"vendor": "Cisco", "src": SRC, "dst": DST, "dpt": "500"}),
    "ngips": (f"2026-12-24T10:11:12Z fp1 Alerts %NGIPS-0-430003: DeviceUUID: 1c8f, AccessControlRuleAction: Allow, SrcIP: {SRC}, DstIP: {DST}, SrcPort: 4242, DstPort: 80, Protocol: tcp", {"vendor": "Cisco", "src": SRC, "spt": "4242", "dst": DST, "dpt": "80"}),
    "ftd_without_id": (HEADER + f"ftd[7]: ApplicationProtocol: http, Client: webserver, DstIP: {DST}, SrcIP: {SRC}, Message: x", {"src": SRC, "dst": DST}),
    "ap_disjoin": (f"<189>7: Dec 24 10:11:12.173 UTC: %CAPWAPAC_SMGR_TRACE_MESSAGE-5-AP_JOIN_DISJOIN: Chassis 1 R0/4: wncd: AP Event: AP Name: ap1 Mac: 0200.0000.0017 Session-IP: {SRC}[5256] {DST}[5246] Disjoined AP Auth Failure", {"vendor": "Cisco", "src": SRC, "spt": "5256", "dst": DST, "dpt": "5246"}),
    "ap_balanced": (f"<189>7: Dec 24 10:11:12.173 UTC: %LOADBALANCE_TRACE_MESSAGE-5-LB_LOG_MSG: Chassis 2 R0/0: wncmgrd: Loadbalancer Log : AP ( {SRC} ) : Loadbalancer algorithm assigned Instance (5) for site tag (a)", {"src": SRC}),
    "ise_second_part": (HEADER + f"CISE_Failed_Attempts 0000076157 2 1 ConfigVersionId=1567, FailureReason=20977 Subject not found, UserName=bob, IpAddress={SRC}, Step=5418,", {"vendor": "Cisco", "src": SRC, "suser": "bob", "act": "denied"}),
    "junos_sshd": (f'<37>1 2026-12-24T10:11:12Z srx1 sshd - SSHD_LOGIN_FAILED [junos@2636.1.1.1.2.40 username="bob" source-address="{SRC}"]', {"vendor": "Juniper Networks", "src": SRC, "suser": "bob", "act": "denied", "dvchost": "srx1"}),
    "junos_snmpd": (f'<37>1 2026-12-24T10:11:12Z srx1 snmpd 7 SNMPD_AUTH_FAILURE [junos@2636.1.1.1.2.40 function-name="nsa_log_community" source-address="{SRC}" destination-address="{DST}"]', {"src": SRC, "dst": DST, "act": "denied"}),
    "junos_tunnel_out": (f'<30>1 2026-12-24T10:11:12Z srx1 kmd 7 KMD_PM_SA_ESTABLISHED [junos@2636.1.1.1.2.40 local-address="{SRC}" remote-address="{DST}" argument1="outbound"]', {"src": SRC, "dst": DST}),
    "junos_tunnel_in": (f'<30>1 2026-12-24T10:11:12Z srx1 kmd 7 KMD_PM_SA_ESTABLISHED [junos@2636.1.1.1.2.40 local-address="{DST}" remote-address="{SRC}" argument1="inbound"]', {"src": SRC, "dst": DST}),
    "pan_dash": (f"Dec 24 10:11:12 pa1 - 1,2026/12/24 10:11:12,0070,TRAFFIC,end,2561,2026/12/24 10:11:12,{SRC},{DST},0.0.0.0,0.0.0.0,rule1,,,ssl,vsys1,trust,untrust,e1,e2,fwd,2026/12/24 10:11:12,1,1,4242,443,0,0,0x0,tcp,allow,1", {"vendor": "Palo Alto Networks", "src": SRC, "dst": DST, "dvchost": "pa1"}),
    "fortimail_src": (f'<190>date=2026-12-24,time=10:11:12.246,device_id=FEVM02TM23000064,log_id=0400003064,type=virus,subtype=infected,pri=information,from="a@example.com",to="b@example.com",src={SRC},msg="x"', {"vendor": "Fortinet", "src": SRC}),
    "fortimanager": (f'<185>date=2026-12-24 time=10:11:12 tz="+0200" devname=fmg1 device_id=FMG123TZ13111111 log_id=0001010014 type=event subtype=system pri=alert user="bob" msg="x" remote_ip="{SRC}" remote_port=4242', {"vendor": "Fortinet", "src": SRC, "spt": "4242"}),
    "sep_risk": (f"Potential risk found,Computer name: pc1,IP Address: {DST},Detection type: Heuristic,Risk name: Trojan.Gen.2,Actual action: Left alone,Event time: 2026-12-24 10:11:12,User: bob,Source computer: pc2,Source IP: {SRC}", {"vendor": "Symantec", "src": SRC, "suser": "bob"}),
    "sep_level": (f"2026-12-24 10:11:12,Critical,srv1,Event Description: [SID: 20521] Web Attack: x blocked,Local Host IP: {SRC},Remote Host IP: {DST},Outbound,TCP,Begin: 2026-12-24 10:11:12,Local Port: 4242,Remote Port: 80", {"vendor": "Symantec", "src": SRC, "spt": "4242", "dst": DST, "dpt": "80"}),
    "duo_port": ('{"access_device":{"ip":"2001:db8::1#4242"},"result":"denied"}', {"c6a2": "2001:db8::1", "spt": "4242"}),
    "json_list_of_one": ('{"src_ip":["%s"],"dst_ip":["%s"]}' % (SRC, DST), {"src": SRC, "dst": DST}),
}


@pytest.mark.parametrize("line, expected", CASES.values(), ids=CASES)
def test_reported_fields(line, expected):
    found = fields(line)
    assert {key: found.get(key) for key in expected} == expected


def test_a_repeated_message_is_kept_whole():
    line = HEADER + f"sshd[7]: message repeated 2 times: [ Failed password for root from {SRC} port 4242 ssh2]"
    assert normalize_event(parse_syslog(line)).msg.startswith("message repeated 2 times: [")


@pytest.mark.parametrize("line", [
    '{"priority":{"a":1},"message":"hello","timestamp":"2026-12-24T10:11:12Z"}',
    '{"PRIORITY":[1],"MESSAGE":"hello","__REALTIME_TIMESTAMP":"1798107072000000"}',
    '{"pri":[1],"msg":"hello"}',
    '{"syslogpriority":{"a":1},"msg":"hello"}',
])
def test_an_odd_json_priority_writes_no_traceback(line, caplog):
    """A sender could fill the log with a traceback for each message."""
    with caplog.at_level(logging.WARNING):
        assert convert_line(line).startswith("CEF:0|")
    assert not caplog.records


@pytest.mark.parametrize("epoch, milliseconds", [
    ("948136486.721000837", 948136486721), ("1798107072.5", 1798107072500), ("1798107072", 1798107072000), ("1798107072123", 1798107072123),
])
def test_meraki_times(epoch, milliseconds):
    event = parse_syslog(f"<134>1 {epoch} MX60 flows src={SRC} dst={DST} mac={MAC} protocol=udp")
    assert event.source_hint == "meraki"
    assert round(event.ts.timestamp() * 1000) == milliseconds


# A stranger chose a part of these messages: it must not become the source.
KUBE = json.dumps({"category": "kube-audit", "properties": {"log": json.dumps({
    "kind": "Event", "apiVersion": "audit.k8s.io/v1", "requestURI": '/a?x=,"sourceIPs":["203.0.113.66"],"code":200}', "verb": "get",
    "user": {"username": 'bob","sourceIPs":["203.0.113.66"]'}, "sourceIPs": [SRC], "responseStatus": {"code": 403}}, separators=(",", ":"))}})


@pytest.mark.parametrize("line, src", [
    (KUBE, SRC),
    ("2026-12-24 5:58:55,832 | bob | Admin | 203.0.113.66 | x | LICENSE | ROTATE | - x |  | " + SRC + " | - | LOGIN | FAILED | - Login failed", None),
    (f'<190>2026-12-24 10:11:12.830 +0100  waf1 TR {DST} 443 {SRC} 4242 "-" 203.0.113.66 1 GET TLSv1.3 www.example.com HTTP/1.1 200 16002', SRC),
    (HEADER + f"sshd[7]: Invalid user bob from 203.0.113.66 port 1 from {SRC} port 4242 ", SRC),
    (f'<37>1 2026-12-24T10:11:12Z srx1 sshd - SSHD_LOGIN_FAILED [junos@2636.1.1.1.2.40 username="bob\\" source-address=\\"203.0.113.66" source-address="{SRC}"] '
     "1,2026/12/24 10:11:12,0070,TRAFFIC,end,2561,2026/12/24 10:11:12,203.0.113.66,203.0.113.9,0.0.0.0,0.0.0.0,r,,,ssl", SRC),
    (HEADER + f'httpd[7]: {SRC} - a | 203.0.113.66 - b [24/Dec/2026:10:11:12 +0000] "GET / HTTP/1.1" 401 7', SRC),
    (HEADER + f'httpd[7]: {SRC} - {"a" * 100} {"b" * 90}|{"c" * 100} | 203.0.113.66 - b [24/Dec/2026:10:11:12 +0000] "GET / HTTP/1.1" 401 7', SRC),
    (HEADER + 'httpd[7]: pc7.example.com - a | 203.0.113.66 - b [24/Dec/2026:10:11:12 +0000] "GET / HTTP/1.1" 401 7', None),
    ('{"c-ip":"%s","x-c-country":"US","x-cs-src-ip":"-","cs-uri":"/?x-cs-src-ip=203.0.113.66"}' % SRC, SRC),
], ids=["kubernetes", "ping_federate", "barracuda", "sshd", "junos", "login_name", "long_login_name", "client_name", "netskope"])
def test_a_stranger_does_not_choose_the_source(line, src):
    assert fields(line).get("src") == src


def test_junos_programs_are_not_called_a_firewall():
    line = f'<37>1 2026-12-24T10:11:12Z sw1 sshd - SSHD_LOGIN_FAILED [junos@2636.1.1.1.2.40 username="bob" source-address="{SRC}"]'
    assert convert_line(line).startswith("CEF:0|Juniper Networks|Junos|auto|junos.SSHD_LOGIN_FAILED|")


@pytest.mark.parametrize("names", [
    ("feature_uid", "product_uid"), ("analystVerdict", "detectionTime"), ("microsoft_oauth_user_id", "created_by"), ("triggeringEvents", "cloudAccounts"),
    ("last_client", "var_key"), ("from_zone", "to_zone"), ("action_local_ip", "action_remote_ip"), ("composite_id", "cid"), ("IPSourceAddress", "MitigationSystem"),
])
@pytest.mark.parametrize("place", ["query", "payload"])
def test_the_query_of_a_web_request_does_not_name_the_product(names, place):
    record = {"client_ip": SRC, "message": "request", "status": 200, place: {name: "1" for name in names}}
    event = normalize_event(parse_syslog(json.dumps(record)))
    assert event.bundled_pattern is None
    assert event.extras.get("linux.src") == SRC


SEP = HEADER + "SymantecServer: Virus found,IP Address: {local},Computer name: pc1,Source: Auto-Protect scan,Risk name: EICAR,Occurrences: 1,{file},Actual action: Cleaned by deletion,User: bob{origin},Disposition: Bad"


@pytest.mark.parametrize("file, origin, expected", [
    ("c:/x", f",Source computer: pc2,Source IP: {SRC}", (SRC, "pc2", DST, "pc1")),
    ("c:/x", ",Source computer: ,Source IP: ", (DST, "pc1", None, None)),
    ("c:/x", ",Source computer: pc2,Source IP: 0.0.0.0", (DST, "pc1", None, None)),
    ("c:/x", "", (DST, "pc1", None, None)),
    ("c:/a,Source IP: 203.0.113.66,b", "", (DST, "pc1", None, None)),
    ("c:/a,User: x,Source computer: y,Source IP: 203.0.113.66,b", "", (DST, "pc1", None, None)),
    ("c:/a,Source computer: y,Source IP: 203.0.113.66,b", f",Source computer: pc2,Source IP: {SRC}", (DST, "pc1", None, None)),
])
def test_symantec_addresses_and_names_belong_together(file, origin, expected):
    found = fields(SEP.format(local=DST, file=file, origin=origin))
    assert tuple(found.get(name) for name in ("src", "shost", "dst", "dhost")) == expected


def test_a_process_id_comes_from_the_header_only():
    line = "squid: 1340875127.391 108 192.0.2.1 TCP_MISS/200 2545 GET http://www.example.com/a?pid=4242 - DIRECT/198.51.100.2 text/html"
    assert "dvcpid" not in fields(HEADER + line)
    assert fields(HEADER + line.replace("squid:", "squid[7]:"))["dvcpid"] == "7"


@pytest.mark.parametrize("line, expected", [
    (f"%ASA-6-302013: Built outbound TCP connection 7 for outside:{DST}/443 ({DST}/443) to dmz:web_srv/5678 (web_srv/5678)", ("web_srv", None, DST)),
    (f"%ASA-4-106023: Deny tcp src MG:exp-srv/64593 dst out:{DST}/2511 by access-group \"a\"", ("exp-srv", None, DST)),
    (f"%ASA-4-106023: Deny tcp src outside:{DST}/80 dst inside:www.example.com/443 by access-group \"a\" dst_name=x src_name=y", (None, "www.example.com", None)),
    (f"%ASA-4-106023: Deny tcp src outside:{DST}/80 dst inside:{SRC}/443 by access-group \"a\" dst_name=x src_name=y", (None, None, SRC)),
    (f"%ASA-5-304001: {SRC} Accessed URL {DST}:/a?dst_name=x&src_name=y dst_name=x", (None, None, DST)),
])
def test_names_in_place_of_addresses(line, expected):
    """The "names" command of a firewall; a name in a URL is not one of them."""
    found = fields(HEADER + line)
    assert (found.get("shost"), found.get("dhost"), found.get("dst")) == expected


@pytest.mark.parametrize("address", ["::ffff:192.0.2.1", "::FFFF:c000:201", "0:0:0:0:0:FFFF:C000:0201"])
@pytest.mark.parametrize("line", [
    HEADER + "haproxy[7]: %s:58430 [14/Nov/2026:22:45:11.608] main main/<NOSRV> -1/-1/-1/-1/0 401 248 - - PR-- 0/0/0/0/0 0/0 \"GET / HTTP/1.1\"",
    HEADER + "app: src=%s x=1", '{"src_ip":"%s"}', '{"EPOEvents.AgentGUID":"1","EPOEvents.AnalyzerName":"x","EPOEvents.SourceIPV6":"%s"}',
], ids=["haproxy", "pairs", "json", "trellix"])
def test_ipv4_written_as_ipv6(line, address):
    found = fields(line % address)
    assert found.get("src") == SRC and "c6a2" not in found


def test_an_azure_record_of_several_flows_names_none():
    record = {"category": "FlowLogFlowEvent", "flowRecords": {"flows": [{"flowGroups": [{"rule": "r", "flowTuples": [
        f"1798107072000,{SRC},{DST},23956,443,6,O,D,NX,0,0,0,0", f"1798107072000,{DST},{SRC},23956,443,6,O,D,NX,0,0,0,0"]}]}]}}
    assert "src" not in fields(json.dumps(record))
    record["flowRecords"]["flows"][0]["flowGroups"][0]["flowTuples"].pop()
    found = fields(json.dumps(record))
    assert (found["src"], found["dst"], found["act"], found["vendor"]) == (SRC, DST, "denied", "Microsoft")


@pytest.mark.parametrize("line, expected", [
    ("<166>1 2026-12-24T10:11:12Z esx1 Hostd: info vsansystem[21254123] [vSAN@1234 sub=AccessChecker opId=0] Shared secret from 192.0.2.1 logged in as VMware-client/6.5.0", {"src": SRC, "vendor": "VMware"}),
    ('{"source_entity":{"asset_name":"192.0.2.1","mac":"00:00:5E:00:53:01"},"destination_entity":{"asset_name":"PLC 1"},"dst_port":67}', {"src": SRC, "dst": None, "vendor": "Claroty"}),
    ('{"src":"192.0.2.1","spt":4242,"dst":"198.51.100.2","clientIp":"203.0.113.9"}', {"src": SRC, "dst": DST}),
], ids=["esxi", "claroty", "src_and_client"])
def test_more_sources(line, expected):
    found = fields(line)
    assert {key: found.get(key) for key in expected} == expected
