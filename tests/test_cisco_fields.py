"""Addresses, ports, protocol and action taken from Cisco message text."""

import time

import pytest

from syslogcef import convert_line, normalize_event, parse_syslog

KEYS = (
    "act", "proto", "src", "spt", "dst", "dpt", "duser", "externalId",
    "deviceInboundInterface", "deviceOutboundInterface", "accessList",
    "sourceTranslatedAddress", "sourceTranslatedPort",
    "destinationTranslatedAddress", "destinationTranslatedPort", "c6a2", "c6a3",
)


def extract(body):
    kv = normalize_event(parse_syslog(f"<166>Dec  1 12:34:56 fw1 {body}")).kv
    return {k: kv[k] for k in KEYS if k in kv}


def flow(act, proto, src, spt, dst, dpt, inbound=None, outbound=None, **extra):
    out = dict(act=act, proto=proto, src=src, spt=spt, dst=dst, dpt=dpt,
               deviceInboundInterface=inbound, deviceOutboundInterface=outbound, **extra)
    return {k: v for k, v in out.items() if v is not None}


CASES = {
    "asa inbound connection": (
        "%ASA-6-302013: Built inbound TCP connection 123 for outside:198.51.100.7/5555 (198.51.100.7/5555) to inside:10.2.2.2/443 (203.0.113.9/8443)",
        flow("built", "TCP", "198.51.100.7", "5555", "10.2.2.2", "443", "outside", "inside", externalId="123",
             destinationTranslatedAddress="203.0.113.9", destinationTranslatedPort="8443"),
    ),
    # The lower-security side is always listed first, so for an outbound
    # connection the initiator is the second endpoint.
    "asa outbound connection": (
        "%ASA-6-302013: Built outbound TCP connection 8 for outside:198.51.100.7/443 (198.51.100.7/443) to inside:10.0.0.5/50000 (203.0.113.1/50000)",
        flow("built", "TCP", "10.0.0.5", "50000", "198.51.100.7", "443", "inside", "outside", externalId="8",
             sourceTranslatedAddress="203.0.113.1", sourceTranslatedPort="50000"),
    ),
    "asa udp with identity": (
        "%ASA-6-302015: Built inbound UDP connection 9 for outside:198.51.100.7/53 (198.51.100.7/53)(LOCAL\\bob) to inside:10.2.2.2/53 (10.2.2.2/53) (bob)",
        flow("built", "UDP", "198.51.100.7", "53", "10.2.2.2", "53", "outside", "inside", externalId="9"),
    ),
    "asa teardown": (
        "%ASA-6-302014: Teardown TCP connection 123 for outside:198.51.100.7/5555 to inside:10.2.2.2/443 duration 0:00:30 bytes 1234 TCP FINs",
        flow("teardown", "TCP", "198.51.100.7", "5555", "10.2.2.2", "443", "outside", "inside", externalId="123"),
    ),
    # The numbers after ICMP addresses are identifiers, not ports.
    "asa icmp outbound": (
        "%ASA-6-302020: Built outbound ICMP connection for faddr 198.51.100.7/0 gaddr 203.0.113.1/7 laddr 10.0.0.5/7 type 8 code 0",
        flow("built", "ICMP", "10.0.0.5", None, "198.51.100.7", None, sourceTranslatedAddress="203.0.113.1"),
    ),
    "asa acl deny": (
        '%ASA-4-106023: Deny tcp src outside:198.51.100.7/5555 dst inside:10.2.2.2/443 by access-group "out_in" [0x0, 0x0]',
        flow("denied", "TCP", "198.51.100.7", "5555", "10.2.2.2", "443", "outside", "inside", accessList="out_in"),
    ),
    "asa acl deny icmp": (
        '%ASA-4-106023: Deny icmp src outside:198.51.100.7 dst inside:10.2.2.2 (type 8, code 0) by access-group "out_in"',
        flow("denied", "ICMP", "198.51.100.7", None, "10.2.2.2", None, "outside", "inside", accessList="out_in"),
    ),
    "asa access-list log": (
        "%ASA-6-106100: access-list out_in permitted udp outside/198.51.100.7(5555)(LOCAL\\bob) -> inside/10.2.2.2(53) hit-cnt 1 first hit [0x1, 0x0]",
        flow("permitted", "UDP", "198.51.100.7", "5555", "10.2.2.2", "53", "outside", "inside", accessList="out_in", duser="bob"),
    ),
    "asa inbound denied": (
        "%ASA-2-106001: Inbound TCP connection denied from 198.51.100.7/5555 to 10.2.2.2/80 flags SYN  on interface outside",
        flow("denied", "TCP", "198.51.100.7", "5555", "10.2.2.2", "80", "outside"),
    ),
    "asa udp denied": (
        "%ASA-2-106006: Deny inbound UDP from 198.51.100.7/53 to 10.2.2.2/53 on interface outside",
        flow("denied", "UDP", "198.51.100.7", "53", "10.2.2.2", "53", "outside"),
    ),
    "asa no connection": (
        "%ASA-6-106015: Deny TCP (no connection) from 198.51.100.7/80 to 10.2.2.2/1234 flags RST  on interface outside",
        flow("denied", "TCP", "198.51.100.7", "80", "10.2.2.2", "1234", "outside"),
    ),
    "asa reverse path": (
        "%ASA-1-106021: Deny UDP reverse path check from 10.9.9.9 to 10.2.2.2 on interface outside",
        flow("denied", "UDP", "10.9.9.9", None, "10.2.2.2", None, "outside"),
    ),
    # A translation names no destination: "to" is the translated source.
    "asa translation": (
        "%ASA-6-305011: Built dynamic TCP translation from inside:10.0.0.5/1234 to outside:203.0.113.1/40000",
        flow("built", "TCP", "10.0.0.5", "1234", None, None, "inside", "outside",
             sourceTranslatedAddress="203.0.113.1", sourceTranslatedPort="40000"),
    ),
    "asa to the box": (
        "%ASA-3-710003: TCP access denied by ACL from 198.51.100.7/5555 to outside:203.0.113.1/22",
        flow("denied", "TCP", "198.51.100.7", "5555", "203.0.113.1", "22", "outside"),
    ),
    "asa login": (
        '%ASA-6-605004: Login denied from 198.51.100.7/5555 to outside:203.0.113.1/ssh for user "bob"',
        flow("denied", None, "198.51.100.7", "5555", "203.0.113.1", None, "outside", duser="bob"),
    ),
    "ftd connection event": (
        "%FTD-1-430003: EventPriority: Low, DeviceUUID: 1-2, AccessControlRuleAction: Block, SrcIP: 198.51.100.7, DstIP: 10.2.2.2, "
        "SrcPort: 5555, DstPort: 443, Protocol: tcp, IngressInterface: outside, EgressInterface: inside, AccessControlRuleName: Block bad, really, User: No Authentication Required",
        flow("Block", "TCP", "198.51.100.7", "5555", "10.2.2.2", "443", "outside", "inside", accessList="Block bad, really"),
    ),
    "ios acl": (
        "%SEC-6-IPACCESSLOGP: list 100 denied tcp 198.51.100.7(1024) -> 10.2.2.2(80), 1 packet",
        flow("denied", "TCP", "198.51.100.7", "1024", "10.2.2.2", "80", accessList="100"),
    ),
    "ios acl with interface": (
        "%SEC-6-IPACCESSLOGP: list EDGE-IN denied udp 198.51.100.7(1024) (GigabitEthernet0/1 0011.2233.4455) -> 10.2.2.2(53), 3 packets",
        flow("denied", "UDP", "198.51.100.7", "1024", "10.2.2.2", "53", "GigabitEthernet0/1", accessList="EDGE-IN"),
    ),
    "ios acl icmp": (
        "%SEC-6-IPACCESSLOGDP: list 100 permitted icmp 198.51.100.7 -> 10.2.2.2 (8/0), 1 packet",
        flow("permitted", "ICMP", "198.51.100.7", None, "10.2.2.2", None, accessList="100"),
    ),
    "ios standard acl": (
        "%SEC-6-IPACCESSLOGS: list 10 denied 198.51.100.7 1 packet",
        flow("denied", None, "198.51.100.7", None, None, None, accessList="10"),
    ),
    "ios login": (
        "%SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: bob] [Source: 198.51.100.7] [localport: 22] [Reason: Login Authentication Failed] at 12:34:56 UTC Tue Dec 1 2026",
        flow("denied", None, "198.51.100.7", None, None, "22", duser="bob"),
    ),
}


@pytest.mark.parametrize("name", CASES)
def test_fields(name):
    body, expected = CASES[name]
    assert extract(body) == expected


@pytest.mark.parametrize("name", CASES)
def test_output_is_strict_clean(name):
    # A line that converted under --strict before must still convert.
    assert convert_line(f"<166>Dec  1 12:34:56 fw1 {CASES[name][0]}", strict=True).startswith("CEF:0|Cisco|")


def test_rendered_extensions():
    cef = convert_line(f"<166>Dec  1 12:34:56 fw1 {CASES['asa acl deny'][0]}")
    for pair in ("act=denied", "proto=TCP", "src=198.51.100.7", "spt=5555", "dst=10.2.2.2", "dpt=443",
                 "deviceInboundInterface=outside", "deviceOutboundInterface=inside",
                 "cs2Label=accessList", "cs2=out_in"):
        assert f" {pair} " in cef


def test_ipv6_goes_to_the_ipv6_fields():
    body = "%ASA-6-302013: Built inbound TCP connection 1 for outside:2001:db8::7/5555 (2001:db8::7/5555) to inside:2001:db8::2/443 (2001:db8::2/443)"
    found = extract(body)
    assert (found["c6a2"], found["c6a3"]) == ("2001:db8::7", "2001:db8::2")
    assert (found["spt"], found["dpt"]) == ("5555", "443")
    assert "src" not in found and "dst" not in found
    cef = convert_line(f"<166>Dec  1 12:34:56 fw1 {body}", strict=True)
    assert " c6a2Label=Source IPv6 Address c6a2=2001:db8::7 " in cef
    assert " c6a3Label=Destination IPv6 Address c6a3=2001:db8::2 " in cef


def test_long_ftd_values_fit_the_dictionary():
    keys = ("AccessControlRuleAction", "Protocol", "IngressInterface", "EgressInterface", "AccessControlRuleName")
    body = "%FTD-1-430003: " + ", ".join(f"{key}: {'x' * 1500}" for key in keys)
    # cs1 (the raw line) has its own limit, so check the extracted fields only.
    from syslogcef.validation import validate_extensions

    found = extract(body)
    found["cs2"] = found.pop("accessList")
    assert [str(f) for f in validate_extensions(found) if f.fatal] == []


def test_ipv4_output_has_no_ipv6_labels():
    assert "c6a" not in convert_line(f"<166>Dec  1 12:34:56 fw1 {CASES['asa acl deny'][0]}")


def test_explicit_pairs_in_the_message_win():
    assert extract("%ASA-4-106023: Deny tcp src outside:198.51.100.7/1 dst inside:10.2.2.2/2 src=192.0.2.1")["src"] == "192.0.2.1"


@pytest.mark.parametrize(
    "body",
    [
        "%ASA-6-302013: Built inbound TCP connection",
        "%ASA-6-302013: Built inbound TCP connection 1 for outside:web/99999 (x/1) to inside:db/1 (y/2)",
        "%ASA-4-106023: Deny tcp src outside:999.1.1.1/70000 dst inside:/ by access-group \"\"",
        "%FTD-1-430003: SrcIP: nope, DstIP: , SrcPort: -1, DstPort: 70000",
        "%SEC-6-IPACCESSLOGP: list",
        "%ASA-5-111008: User 'enable_15' executed the 'write mem' command.",
    ],
)
def test_unusable_values_are_left_out(body):
    found = extract(body)
    assert not {"src", "dst", "spt", "c6a2", "c6a3"} & set(found)
    assert found.get("dpt") in (None, "1")
    assert convert_line(f"<166>Dec  1 12:34:56 fw1 {body}", strict=True)


def test_hostile_text_stays_fast():
    start = time.perf_counter()
    for code, unit in (("ASA-6-302013", "Built inbound TCP connection 1 for "), ("FTD-1-430003", ", a: "),
                       ("FTD-1-430003", "a "), ("SEC-6-IPACCESSLOGP", "list ("), ("ASA-6-106100", "access-list x denied tcp ")):
        convert_line(f"<166>Dec  1 12:34:56 fw1 %{code}: " + unit * 5_000)
    assert time.perf_counter() - start < 2
