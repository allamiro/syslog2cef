"""FortiGate, Sophos and ESXi records carry the fields the device logged."""

from __future__ import annotations

import pytest

from syslogcef import convert_line
from syslogcef.cef import MappingResolver
from syslogcef.mappings import load_mapping
from syslogcef.normalizer import normalize
from syslogcef.parsers import autodetect_and_parse
from syslogcef.validation import CEFValidationError

FORTIGATE = (
    '<189>date=2024-01-15 time=10:20:30 devname="FG100" logid="0000000013" type="traffic" subtype="forward" '
    'level="notice" srcip={src} srcport=51234 srcintf="port1" dstip={dst} dstport=53 dstintf="wan1" policyid=7 '
    'sessionid=99 proto=17 action="accept" service="DNS" transip=203.0.113.4 transport=60000 '
    'sentbyte=70 rcvdbyte=150 user="bob"'
)
SOPHOS = (
    '<30>device="SFW" date=2017-01-31 time=18:13:40 timezone="IST" device_name="CR750iNG-XP" log_id=010101600001 '
    'log_type="Firewall" status="Allow" priority=Information fw_rule_id=2 user_name="alice" '
    'application="{app}" in_interface="PortB" out_interface="PortA" src_ip={src} dst_ip={dst} protocol="TCP" '
    'src_port=22623 dst_port=80 sent_bytes=100 recv_bytes=200 tran_src_ip={nat} tran_src_port={nat_port} '
    'tran_dst_ip= tran_dst_port=0'
)
ESXI = "<166>2024-01-15T10:20:30.123Z {host} Hostd: info hostd[2099] VMware event"


def extensions(line: str, mapping: str) -> dict:
    convert_line(line, strict=True)  # must not raise
    event = normalize(autodetect_and_parse(line))
    return MappingResolver(load_mapping(mapping)).resolve_raw_extensions(event.as_field_dict())


def assert_contains(actual: dict, expected: dict) -> None:
    assert {key: actual.get(key) for key in expected} == expected


def test_fortigate_traffic():
    ext = extensions(FORTIGATE.format(src="10.1.1.10", dst="8.8.8.8"), "fortinet")
    assert_contains(ext, {
        "src": "10.1.1.10", "spt": "51234", "dst": "8.8.8.8", "dpt": "53", "proto": "UDP", "act": "accept",
        "app": "DNS", "suser": "bob", "out": "70", "in": "150", "externalId": "99",
        "deviceInboundInterface": "port1", "deviceOutboundInterface": "wan1",
        "sourceTranslatedAddress": "203.0.113.4", "sourceTranslatedPort": "60000",
        "cs2Label": "policyId", "cs2": "7",
    })
    assert "cs3Label" not in ext and "destinationTranslatedPort" not in ext


def test_fortigate_web_filter_url_is_cut_to_the_key_length():
    line = (
        '<188>date=2024-01-15 time=10:20:30 devname="FG100" logid="0316013056" type="utm" subtype="webfilter" '
        f'srcip=10.1.1.10 dstip=8.8.8.8 hostname="www.example.com" url="/{"a" * 2000}" action="blocked" msg="URL blocked"'
    )
    ext = extensions(line, "fortinet")
    assert ext["dhost"] == "www.example.com"
    assert ext["request"] == "/" + "a" * 1022


def test_sophos_firewall():
    ext = extensions(
        SOPHOS.format(app="Microsoft Windows Update Service", src="10.1.1.1", dst="8.8.4.4", nat="203.0.113.4", nat_port=61000),
        "sophos",
    )
    assert_contains(ext, {
        "src": "10.1.1.1", "spt": "22623", "dst": "8.8.4.4", "dpt": "80", "proto": "TCP", "act": "Allow",
        "app": "Microsoft Windows Update Servic", "suser": "alice", "out": "100", "in": "200",
        "deviceInboundInterface": "PortB", "deviceOutboundInterface": "PortA",
        "sourceTranslatedAddress": "203.0.113.4", "sourceTranslatedPort": "61000",
        "cs2Label": "firewallRuleId", "cs2": "2",
    })


def test_translated_port_without_an_address_is_left_out():
    ext = extensions(SOPHOS.format(app="", src="10.1.1.1", dst="8.8.4.4", nat="", nat_port=0), "sophos")
    assert not [key for key in ext if "Translated" in key]


@pytest.mark.parametrize(
    "line, mapping",
    [
        (FORTIGATE.format(src="2001:db8::1", dst="2001:db8::2"), "fortinet"),
        (SOPHOS.format(app="x", src="2001:db8::1", dst="2001:db8::2", nat="", nat_port=0), "sophos"),
        ("<166>Jan  1 12:34:56 fw1 %ASA-6-999999: x src=2001:db8::1 dst=2001:db8::2", "cisco_asa"),
    ],
)
def test_ipv6_addresses_use_the_ipv6_keys(line, mapping):
    ext = extensions(line, mapping)
    assert "src" not in ext and "dst" not in ext
    assert_contains(ext, {
        "c6a2Label": "Source IPv6 Address", "c6a2": "2001:db8::1",
        "c6a3Label": "Destination IPv6 Address", "c6a3": "2001:db8::2",
    })


@pytest.mark.parametrize("port, key6", [("sourceTranslatedPort", "c6a4"), ("destinationTranslatedPort", "c6a1")])
def test_translated_port_stays_with_an_ipv6_address_the_mapping_set(port, key6):
    mapping = {"split_addresses": True, "extensions": {port: "%(port)s", f"{key6}Label": "NAT", key6: "%(nat)s"}}
    assert f" {port}=60000 " in convert_line("nat=2001:db8::9 port=60000", mapping=mapping)
    assert f" {port}=" not in convert_line("port=60000", mapping=mapping)


def test_translated_ipv6_address_is_kept():
    line = FORTIGATE.format(src="2001:db8::1", dst="2001:db8::2").replace("203.0.113.4", "2001:db8:f::9")
    ext = extensions(line, "fortinet")
    assert_contains(ext, {"c6a4Label": "Source Translated IPv6 Address", "c6a4": "2001:db8:f::9"})
    assert "sourceTranslatedAddress" not in ext


@pytest.mark.parametrize("value", ["notanip", "10.0.0.999", "a:b", "2001:db8::zz"])
def test_strict_still_reports_a_bad_address(value):
    with pytest.raises(CEFValidationError, match="src: expected an IPv4"):
        convert_line(FORTIGATE.format(src=value, dst="8.8.8.8"), strict=True)


@pytest.mark.parametrize("host, dvc", [("esx01.example.com", None), ("esx01", None), ("10.9.0.1", "10.9.0.1"), ("2001:db8::1", None)])
def test_esxi_dvc_is_an_address_or_absent(host, dvc):
    ext = extensions(ESXI.format(host=host), "vmware")
    assert ext.get("dvc") == dvc
    assert ext["shost"] == host


def test_split_addresses_is_opt_in_for_custom_mappings():
    line = "<13>Dec  1 12:34:56 h1 app: src=2001:db8::1"
    mapping = {"extensions": {"src": "%(src)s"}}
    assert " src=2001:db8::1 " in convert_line(line, mapping=mapping) + " "
    assert " c6a2=2001:db8::1" in convert_line(line, mapping={**mapping, "split_addresses": True})
    # A mapping that fills the IPv6 key itself keeps its own value.
    own = {"split_addresses": True, "extensions": {"src": "%(src)s", "c6a2Label": "x", "c6a2": "::9"}}
    assert " c6a2=::9" in convert_line(line, mapping=own)


def test_split_addresses_must_be_a_boolean():
    with pytest.raises(ValueError, match="'split_addresses' must be true or false"):
        convert_line("x", mapping={"split_addresses": "yes"})


@pytest.mark.parametrize("proto, name", [("6", "TCP"), ("58", "IPV6-ICMP"), ("udp", "UDP"), ("200", "200")])
def test_proto_name(proto, name):
    fields = normalize(autodetect_and_parse(f"<13>Dec  1 12:34:56 h1 app: proto={proto}")).as_field_dict()
    assert (fields["proto"], fields["proto_name"]) == (proto, name)
