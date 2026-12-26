"""Pattern files that read JSON, CSV and key=value messages by name."""

import json

import pytest

from syslogcef import convert_line, custom
from syslogcef.custom import PatternFileError, _is_anchored
from syslogcef.formats import FormatError, MessageFormat, check_values, translate


@pytest.fixture
def load(tmp_path):
    def loader(*entries):
        path = tmp_path / "patterns.json"
        path.write_text(json.dumps({"patterns": list(entries)}), encoding="utf-8")
        return custom.load_patterns(path)

    with custom.isolated_patterns():
        yield loader


def ends(record):
    return record.split(" cs1Label=")[0]


def test_json_by_path(load):
    load({"name": "acme", "match": "msg", "app": "acme", "format": "json", "vendor": "Acme", "product": "WAF",
          "fields": {"src": ["client.ip", "ip"], "spt": "client.port", "act": "verdict", "event_code": "rule.id", "event_name": "rule.title", "dst": "peers.0.ip"},
          "values": {"act": {"Deny": "denied"}}})
    message = {"client": {"ip": "192.0.2.7", "port": 5123}, "verdict": "DENY", "rule": {"id": 942100, "title": "SQL injection"}, "peers": [{"ip": "10.0.0.8"}]}
    record = convert_line("<134>Dec 24 10:11:12 waf1 acme: " + json.dumps(message), strict=True)
    assert record.startswith("CEF:0|Acme|WAF|auto|942100|SQL injection|")
    for pair in ("src=192.0.2.7", "spt=5123", "dst=10.0.0.8", "act=denied", "dvchost=waf1"):
        assert f" {pair}" in ends(record)


@pytest.mark.parametrize("entry", [
    {"format": "json", "fields": {"act": "verdict"}},
    {"regex": '^.{0,20}"verdict": ?"(?P<act>[a-z]{1,9})"'},
    {"regex": '^.{0,20}"verdict": ?"(?P<act>[a-z]{1,9})"', "format": "json", "fields": {"src": "ip"}},
])
def test_values_are_translated_once(load, entry):
    load({"name": "acme", "match": "msg", "app": "acme", "values": {"act": {"allow": "deny", "deny": "allow"}}, **entry})
    record = convert_line('<134>Dec 24 10:11:12 waf1 acme: {"verdict": "allow", "ip": "192.0.2.7"}')
    assert " act=deny " in record


def test_json_line_without_a_header(load):
    load({"name": "acme", "match": "msg", "format": "json", "vendor": "Acme", "product": "WAF", "contains": "acme-waf", "fields": {"src": "who"}})
    assert " src=192.0.2.7 " in convert_line('{"kind":"acme-waf","who":"192.0.2.7"}')
    assert "|Acme|" not in convert_line('{"kind":"other","who":"192.0.2.7"}')


def test_csv_columns_fill_the_header(load):
    load({"name": "door", "match": "line", "regex": r"^\d{4}-[^;]+;door", "timestamp_format": "iso8601", "vendor": "Acme", "product": "Door",
          "format": {"type": "csv", "delimiter": ";", "columns": ["ts", "host", "", "suser", "act", "src"]}})
    record = convert_line("<13>2026-12-24T10:11:12Z;door7;x;bob;open;192.0.2.9")
    assert record.startswith("CEF:0|Acme|Door|auto|door|")
    for pair in ("rt=1798107072000", "dvchost=door7", "suser=bob", "act=open", "src=192.0.2.9"):
        assert f" {pair}" in ends(record)


def test_csv_by_number_and_by_name(load):
    fields = MessageFormat({"type": "csv", "columns": ["a", "b"]}, {"src": "b", "duser": 3})
    assert fields.read('x,192.0.2.1,"bob, jr"') == {"src": "192.0.2.1", "duser": "bob, jr"}
    assert fields.read("x") is None


def test_kv_with_other_separators():
    fmt = MessageFormat({"type": "kv", "pair_separator": "; ", "value_separator": ": "}, {"src": "Peer", "duser": "User"})
    assert fmt.read("User: bob smith; Peer: 192.0.2.4; State: up") == {"src": "192.0.2.4", "duser": "bob smith"}


def test_a_repeated_key_is_not_trusted():
    fmt = MessageFormat({"type": "kv", "pair_separator": ", "}, {"src": "ip", "duser": "user"})
    assert fmt.read("user=x, ip=192.0.2.66, ip=198.51.100.9") == {"duser": "x"}
    assert MessageFormat("kv", {"src": "ip"}).read('ip=192.0.2.66 ip="198.51.100.9"') is None


@pytest.mark.parametrize("value", ["-", "", "N/A", "null", "not-an-address"])
def test_placeholders_and_misfits_are_left_out(load, value):
    load({"name": "acme", "match": "msg", "app": "acme", "format": "json", "vendor": "Acme", "product": "WAF", "fields": {"src": "ip", "suser": "who"}})
    record = convert_line("<134>Dec 24 10:11:12 waf1 acme: " + json.dumps({"ip": value, "who": "bob"}), strict=True)
    assert " src=" not in ends(record) and " suser=bob" in ends(record)


def test_names_in_the_log_set_no_header_field(load):
    load({"name": "acme", "match": "line", "contains": "acme", "format": "json", "vendor": "Acme", "product": "WAF"})
    record = convert_line('{"product":"acme","host":"forged","app":"forged","src":"192.0.2.1"}')
    assert "forged" not in ends(record).split(" rt=")[1]
    assert " src=192.0.2.1" in ends(record)


def test_vendor_beside_a_mapping_file(load, tmp_path):
    (tmp_path / "own.json").write_text(json.dumps({"deviceVendor": "?", "eventClassId": "77", "extensions": {"src": "%(src)s"}}))
    entry = {"name": "acme", "match": "msg", "app": "acme", "regex": r"^(?P<src>\S+)$", "vendor": "100% Acme", "product": "X"}
    load({**entry, "mapping": "own.json"})
    assert convert_line("<13>Dec 24 10:11:12 h acme: 192.0.2.1").startswith("CEF:0|100% Acme|X|1.0|77|")


def test_vendor_without_a_mapping_file(load):
    load({"name": "acme", "match": "msg", "app": "acme", "regex": r"^(?P<src>\S+)$", "vendor": "100% Acme", "product": "X"})
    assert convert_line("<13>Dec 24 10:11:12 h acme: 192.0.2.1").startswith("CEF:0|100% Acme|X|auto|acme|192.0.2.1|")


def test_deep_and_huge_json_is_refused_quietly():
    fmt = MessageFormat("json", {"src": "ip"})
    assert fmt.read("[" * 10) is None
    assert fmt.read('{"a":' * 100000) is None
    assert fmt.read('{"a":"' + "x" * 300000 + '"}') is None


@pytest.mark.parametrize("entry, message", [
    ({"format": "xml"}, "must be one of json, kv, csv"),
    ({"format": {"type": "json", "delimiter": ";"}}, "does not take ['delimiter']"),
    ({"format": {"type": "csv", "delimiter": "ab"}, "fields": {"src": 1}}, "one character"),
    ({"format": {"type": "kv", "pair_separator": ""}}, "non-empty string"),
    ({"format": "csv"}, "needs 'fields' or 'columns'"),
    ({"format": "csv", "fields": {"src": 0}}, "column number from 1"),
    ({"format": "csv", "fields": {"src": True}}, "column number from 1"),
    ({"format": "json", "fields": {"src": 3}}, "must be a name"),
    ({"format": "json", "fields": {"src": []}}, "is empty"),
    ({"format": "json", "fields": {"a b": "x"}}, "letters, digits"),
    ({"format": "json", "fields": {"host": "h"}}, "not allowed in a msg pattern"),
    ({"format": "json", "values": {"act": "x"}}, "must be an object of value: replacement"),
    ({"format": "json", "contains": [""]}, "'contains'"),
    ({"format": "json", "vendor": " "}, "'vendor' must be a non-empty string"),
    ({"regex": "x", "fields": {"src": "ip"}}, "'fields' needs a 'format' key"),
    ({}, "missing 'regex' (or 'format')"),
])
def test_mistakes_are_named_at_load_time(load, entry, message):
    with pytest.raises(PatternFileError) as error:
        load({"name": "bad", "match": "msg", **entry})
    assert message in str(error.value) and "bad" in str(error.value)


def test_translate_ignores_case():
    values = check_values({"act": {"Deny": "denied", "1": 2}})
    assert translate({"act": "DENY", "src": "x"}, values) == {"act": "denied", "src": "x"}
    assert translate({"act": "1"}, values) == {"act": "2"}
    with pytest.raises(FormatError):
        check_values([])


@pytest.mark.parametrize("regex, anchored", [
    ("^a", True), ("a", False), ("^a|b", False), ("^(?:a|b)c", True), (r"^\|b", True), (r"^\(|b", False),
    ("^[|]b", True), ("^[]|]b", True), ("^[^]|]b", True), ("(?m)^a", False), ("^(?x: a # |\n)", False),
])
def test_anchored(regex, anchored):
    assert _is_anchored(regex) is anchored


@pytest.mark.parametrize("value, address, port", [
    ("192.0.2.7:443", "src=192.0.2.7", "spt=443"),
    ("[2001:db8::7]:443", "c6a2=2001:db8::7", "spt=443"),
    ("192.0.2.7", "src=192.0.2.7", None),
    ("2001:db8::7", "c6a2=2001:db8::7", None),
])
def test_an_address_is_split_from_its_port(load, value, address, port):
    load({"name": "acme", "match": "msg", "contains": '"acme"', "format": "json", "fields": {"src": "peer"}, "vendor": "Acme", "product": "X"})
    head = convert_line(json.dumps({"acme": 1, "peer": value})).split(" cs1Label=")[0] + " "
    assert f" {address} " in head
    assert f" {port} " in head if port else " spt=" not in head
