"""Formats and wordings that lost the source address, or named no device."""

import logging
import re

import pytest

from syslogcef import convert_line, normalize_event, parse_syslog

HEADER = "<134>Dec 24 10:11:12 h1 "
SRC, DST = "192.0.2.1", "198.51.100.2"
MAC = "00:00:5e:00:53:01"


def fields(line):
    head = convert_line(line).split(" cs1Label=")[0]
    found = dict(re.findall(r"(?<=[ |])(src|spt|dst|dpt|act|suser|duser|smac|c6a2|c6a3|dvchost|requestMethod)=(\S+)", head))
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
