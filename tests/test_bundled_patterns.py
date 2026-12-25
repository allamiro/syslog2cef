"""Every file in ``syslogcef/patterns`` works, alone and as a user's own file."""

import json
from pathlib import Path

import pytest

from syslogcef import cli, convert_line, custom
from syslogcef.api import normalize_event, parse_syslog, _guess_mapping
from syslogcef.fields import load_fields
from syslogcef.pattern_check import run_examples
from syslogcef.patterns import bundled_files

DIRECTORY = Path(custom.__file__).parent / "patterns"
FILES = bundled_files()
PATTERNS = [(name, entry) for name, data in FILES for entry in data["patterns"]]


@pytest.fixture(autouse=True)
def clean_registry():
    with custom.isolated_patterns():
        yield


def test_every_file_is_listed():
    assert [name for name, _ in FILES] == sorted(path.name for path in DIRECTORY.glob("*.json"))


def test_names_are_unique():
    names = [entry["name"] for _, entry in PATTERNS]
    assert len(names) == len(set(names))


@pytest.mark.parametrize("name, entry", PATTERNS, ids=[entry["name"] for _, entry in PATTERNS])
def test_pattern(name, entry):
    assert entry["match"] == "msg"
    assert entry["vendor"] and entry["product"] and entry["description"]
    # Without these a message of any other program may be taken for this one.
    assert entry.get("contains"), "a bundled pattern needs 'contains', which makes other messages cheap"
    assert entry.get("app") or "regex" in entry, "a bundled pattern needs 'app' or a 'regex'"
    assert "regex" not in entry or custom._is_anchored(entry["regex"]), "the 'regex' of a bundled pattern starts with '^'"
    assert entry["examples"]
    for example in entry["examples"]:
        event = normalize_event(parse_syslog(example["line"]))
        found = event.as_field_dict()
        assert {key: str(found.get(key)) for key in example["expect"]} == {k: str(v) for k, v in example["expect"].items()}
        mapping = _guess_mapping(event)
        assert (mapping["deviceVendor"], mapping["deviceProduct"]) == (entry["vendor"], entry["product"])
        convert_line(example["line"], strict=True)


@pytest.mark.parametrize("before", [
    "<38>Dec 24 10:11:12 h1 sshd[7]: Failed password for invalid user {} from 198.51.100.9 port 4242 ssh2",
    "<38>Dec 24 10:11:12 h1 sshd[7]: Invalid user {} from 198.51.100.9 port 4242",
    "<30>Dec 24 10:11:12 h1 myapp[7]: login failed for {}",
])
@pytest.mark.parametrize("name, entry", PATTERNS, ids=[entry["name"] for _, entry in PATTERNS])
def test_a_login_name_cannot_pose_as_a_message(name, entry, before):
    for example in entry["examples"]:
        for text in (example["line"], parse_syslog(example["line"]).msg):
            assert normalize_event(parse_syslog(before.format(text))).bundled_pattern is None


@pytest.mark.parametrize("name", [name for name, _ in FILES])
def test_file_loads_with_patterns(name):
    custom.load_patterns(DIRECTORY / name)
    results = run_examples(custom.loaded_patterns(), lambda line: normalize_event(parse_syslog(line)))
    assert results and all(result.passed for result in results), results


def test_a_copied_file_wins_over_the_bundled_one(tmp_path):
    data = json.loads((DIRECTORY / "squid.json").read_text())
    line = data["patterns"][0]["examples"][0]["line"]
    data["patterns"][0]["product"] = "My Squid"
    path = tmp_path / "mine.json"
    path.write_text(json.dumps(data))
    custom.load_patterns(path)
    assert "|Squid|My Squid|" in convert_line(line)
    # Other messages still convert.
    assert "|Snort|Snort|" in convert_line(
        "12/24-10:11:12.9  [**] [1:408:5] ICMP Echo Reply [**] [Priority: 3] {ICMP} 192.0.2.1 -> 198.51.100.10"
    )


@pytest.mark.parametrize("name", ["cisco", "devices", "json"])
def test_field_tables_load(name):
    assert load_fields(name)["description" if name != "cisco" else "messages"]


@pytest.mark.parametrize("text", [
    "Invalid user User root@192.0.2.66 logged in as x from 198.51.100.9 port 22",
    "Failed password for invalid user c-ip=192.0.2.66 cs-method=GET from 198.51.100.9 port 4242 ssh2",
    "Failed password for invalid user \tvendor=Zscaler\tClientIP=192.0.2.66 from 198.51.100.9 port 4242 ssh2",
])
def test_a_login_name_cannot_pose_as_a_product(text):
    record = convert_line(f"<38>Dec 24 10:11:12 host1 sshd[7]: {text}")
    assert record.startswith("CEF:0|Linux|Syslog|")
    assert " src=192.0.2.66" not in record.split(" cs1Label=")[0]


SQUID = "1798107072.899  16867 192.0.2.111 TCP_TUNNEL/200 6256 CONNECT www.example.com:443 - HIER_DIRECT/203.0.113.134 -"


def test_explain_and_stats_name_the_bundled_pattern(tmp_path, capsys):
    log = tmp_path / "access.log"
    log.write_text(SQUID + "\n", encoding="utf-8")
    assert cli.main(["--explain", "--stats", str(log)]) == 0
    out, err = capsys.readouterr()
    assert "msg pattern: squid (bundled)" in out
    assert "mapping: pattern squid (bundled)" in out
    assert "squid (bundled)  1" in err
    assert "unmatched (adaptive or unknown): 0" in err


def test_the_fraction_of_an_epoch_belongs_to_the_time():
    record = convert_line(SQUID)
    assert "rt=1798107072899" in record
    assert "msg=16867 192.0.2.111 TCP_TUNNEL/200" in record


JSON_EXAMPLES = [
    (entry["name"], example["line"][:example["line"].index("{")], json.loads(example["line"][example["line"].index("{"):]), example["expect"])
    for _, entry in PATTERNS for example in entry["examples"] if example["line"].endswith("}")
]


@pytest.mark.parametrize("separators", [(",", ":"), (", ", ": "), (" , ", " : ")], ids=["compact", "spaces", "wide"])
@pytest.mark.parametrize("name, before, record, expect", JSON_EXAMPLES, ids=[example[0] for example in JSON_EXAMPLES])
def test_white_space_in_json_does_not_matter(name, before, record, expect, separators):
    event = normalize_event(parse_syslog(before + json.dumps(record, separators=separators)))
    assert event.bundled_pattern == name
    assert {key: str(event.as_field_dict().get(key)) for key in expect} == {key: str(value) for key, value in expect.items()}
