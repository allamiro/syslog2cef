"""The Model Context Protocol server (``--mcp``)."""

import io
import json
import subprocess
import sys

import pytest

from syslogcef import custom
from syslogcef.mcp_server import BUNDLED_MAPPINGS, HANDSHAKE_VERSIONS, MAX_LINES, TOOLS, handle, serve

VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
META = {"_meta": {VERSION_KEY: "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}}
ASA = '<166>Dec  1 12:34:56 fw1 %ASA-4-106023: Deny tcp src outside:198.51.100.7/5555 dst inside:10.2.2.2/443 by access-group "out_in"'
ACME = {
    "patterns": [
        {
            "name": "acme",
            "regex": r"^ACME (?P<host>\S+) (?P<app>\w+): (?P<msg>.*)$",
            "mapping": "f5",
            "examples": [{"line": "ACME gw1 vpn: up", "expect": {"host": "gw1"}}],
        }
    ]
}


@pytest.fixture(autouse=True)
def _clean_registry():
    custom.clear_registry()
    yield
    custom.clear_registry()


def request(method, params=None, request_id=1):
    return handle({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}})


def call(tool, **arguments):
    result = request("tools/call", {"name": tool, "arguments": arguments})["result"]
    text = result["content"][0]["text"]
    return (text if result["isError"] else json.loads(text)), result["isError"]


# --- protocol ---


@pytest.mark.parametrize("version", HANDSHAKE_VERSIONS)
def test_initialize_accepts_supported_versions(version):
    result = request("initialize", {"protocolVersion": version, "capabilities": {}, "clientInfo": {}})["result"]
    assert result["protocolVersion"] == version
    assert result["capabilities"] == {"tools": {}}
    assert result["serverInfo"]["name"] == "syslog2cef"
    assert "resultType" not in result


def test_initialize_offers_a_version_when_the_requested_one_is_unknown():
    assert request("initialize", {"protocolVersion": "1999-01-01"})["result"]["protocolVersion"] == HANDSHAKE_VERSIONS[0]


def test_stateless_discover_list_and_call():
    found = request("server/discover", META)["result"]
    assert "2026-07-28" in found["supportedVersions"]
    assert found["resultType"] == "complete"
    assert found["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "syslog2cef"
    listed = request("tools/list", META)["result"]
    assert (listed["resultType"], listed["cacheScope"]) == ("complete", "public")
    called = request("tools/call", {**META, "name": "get_mapping"})["result"]
    assert (called["resultType"], called["isError"]) == ("complete", False)


def test_unsupported_stateless_version():
    error = request("tools/list", {"_meta": {VERSION_KEY: "1900-01-01"}})["error"]
    assert error["code"] == -32022
    assert error["data"]["requested"] == "1900-01-01"
    assert "2026-07-28" in error["data"]["supported"]


def test_every_tool_has_a_usable_definition():
    tools = request("tools/list")["result"]["tools"]
    assert [tool["name"] for tool in tools] == list(TOOLS)
    for tool in tools:
        assert tool["description"] and tool["inputSchema"]["type"] == "object"
        assert set(tool["inputSchema"].get("required", [])) <= set(tool["inputSchema"]["properties"])
        assert tool["annotations"]["readOnlyHint"] is True


@pytest.mark.parametrize(
    "message, code",
    [
        ({"jsonrpc": "2.0", "id": 1, "method": "nope"}, -32601),
        ({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "nope"}}, -32602),
        ({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": ["x"]}}, -32602),
        ({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_mapping", "arguments": [1]}}, -32602),
        ({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": [1]}, -32602),
        ({"jsonrpc": "2.0", "id": 1}, -32600),
        ([], -32600),
        ("text", -32600),
        (None, -32600),
    ],
)
def test_protocol_errors(message, code):
    assert handle(message)["error"]["code"] == code


def test_notifications_and_responses_get_no_answer():
    assert handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert handle({"jsonrpc": "2.0", "id": 5, "result": {}}) is None


def test_batch():
    replies = handle([
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    ])
    assert replies == [{"jsonrpc": "2.0", "id": 1, "result": {}}]


def test_serve_survives_bad_input_and_writes_one_line_per_reply():
    ping = b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
    lone = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "convert_syslog", "arguments": {"lines": ["\ud800 a\u2028b\nc"], "explain": True}}}).encode() + b"\n"
    out = io.BytesIO()
    assert serve(io.BytesIO(b"{bad\n\xff\xfe\n\n" + b"[" * 200_000 + b"\n" + lone + ping), out) == 0
    replies = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [reply.get("error", {}).get("code") for reply in replies] == [-32700, -32700, -32700, None, None]
    assert replies[3]["result"]["isError"] is False
    assert replies[4]["id"] == 1


# --- tools ---


def test_convert():
    data, failed = call("convert_syslog", lines=[ASA, "free text"])
    assert not failed
    assert data["records"][0]["cef"].startswith("CEF:0|Cisco|ASA|")
    assert set(data["records"][0]) == {"cef"}
    assert data["lines_by_parser"]["unknown"] == data["unrecognized"] == 1


def test_convert_explain_names_the_bundled_pattern():
    line = "1798107072.899  16867 192.0.2.111 TCP_MISS/200 6256 GET http://www.example.com/ - HIER_DIRECT/203.0.113.134 -"
    result = call("convert_syslog", lines=[line], explain=True)[0]
    assert result["records"][0]["bundled_pattern"] == "squid"
    assert result["unrecognized"] == 0


def test_convert_explain():
    record = call("convert_syslog", lines=[ASA], explain=True)[0]["records"][0]
    assert (record["parser"], record["mapping"]) == ("rfc3164", "auto cisco_asa")
    assert record["fields"]["src"] == "198.51.100.7"
    assert "raw" not in record["fields"]


def test_convert_reports_dictionary_violations():
    data, _ = call("convert_syslog", lines=[ASA], mapping={"extensions": {"spt": "%(host)s"}})
    assert any(problem.startswith("spt:") for problem in data["records"][0]["problems"])


def test_convert_keeps_continuation_context():
    record = call("convert_syslog", lines=["Dec  1 12:34:56 h1 app: start", "    more"], explain=True)[0]["records"][1]
    assert (record["parser"], record["fields"]["host"]) == ("continuation", "h1")


def test_patterns_apply_to_one_call_only():
    line = "ACME gw1 vpn: up"
    record = call("convert_syslog", lines=[line], patterns=ACME, explain=True)[0]["records"][0]
    assert (record["pattern"], record["mapping"]) == ("acme", "pattern acme")
    assert custom.loaded_patterns() == []
    assert custom.get_registered("acme") is None
    assert "pattern" not in call("convert_syslog", lines=[line], explain=True)[0]["records"][0]
    # Usable as a mode in the same call, and again in the next one.
    assert not call("convert_syslog", lines=[line], patterns=ACME, mode="acme")[1]


def test_patterns_loaded_at_startup_survive_a_call(tmp_path):
    path = tmp_path / "p.json"
    path.write_text(json.dumps(ACME))
    custom.load_patterns(path)
    assert "duplicate name" in call("check_patterns", patterns=ACME)[0]
    assert [pattern.name for pattern in custom.loaded_patterns()] == ["acme"]
    assert call("convert_syslog", lines=["ACME gw1 vpn: up"], explain=True)[0]["records"][0]["pattern"] == "acme"


def test_check_patterns():
    data, failed = call("check_patterns", patterns=ACME)
    assert not failed and data["passed"]
    broken = json.loads(json.dumps(ACME))
    broken["patterns"][0]["examples"][0]["expect"]["host"] = "other"
    data, failed = call("check_patterns", patterns=broken)
    assert not failed and not data["passed"]
    assert any(line.startswith("FAIL acme example 1") for line in data["report"])


def test_get_mapping():
    assert set(call("get_mapping")[0]) == set(BUNDLED_MAPPINGS)
    assert call("get_mapping", name="f5")[0]["deviceVendor"] == "F5 Networks"


def test_find_cef_field():
    fields = call("find_cef_field", query="srcip")[0]["fields"]
    assert "srcip" in fields["src"]["filled_from"]
    assert call("find_cef_field", query="zzz")[0] == {"fields": {}}


@pytest.mark.parametrize(
    "tool, arguments, message",
    [
        ("convert_syslog", {}, "'lines'"),
        ("convert_syslog", {"lines": []}, "'lines'"),
        ("convert_syslog", {"lines": "text"}, "'lines'"),
        ("convert_syslog", {"lines": [1]}, "'lines'"),
        ("convert_syslog", {"lines": ["x"] * (MAX_LINES + 1)}, "at most"),
        ("convert_syslog", {"lines": ["x"], "explain": "yes"}, "'explain'"),
        ("convert_syslog", {"lines": ["x"], "mode": "nope"}, "unknown mode"),
        ("convert_syslog", {"lines": ["x"], "mode": ["rfc3164"]}, "unknown mode"),
        ("convert_syslog", {"lines": ["x"], "mapping": {"extensions": {"src": "%(src"}}}, "src"),
        ("convert_syslog", {"lines": ["x"], "mapping": 5}, "'mapping'"),
        ("convert_syslog", {"lines": ["x"], "mappings": "f5"}, "unknown argument 'mappings'"),
        ("check_patterns", {}, "'patterns'"),
        ("check_patterns", {"patterns": {"patterns": [{"name": "a", "regex": "("}]}}, "patterns: pattern 'a'"),
        ("get_mapping", {"name": "nope"}, "unknown mapping"),
        ("find_cef_field", {"query": " "}, "'query'"),
    ],
)
def test_argument_problems_are_tool_errors(tool, arguments, message):
    text, failed = call(tool, **arguments)
    assert failed and message in text


def test_no_file_named_by_the_client_is_read(tmp_path):
    secret = tmp_path / "mapping.json"
    secret.write_text('{"deviceVendor": "secret"}')
    text, failed = call("convert_syslog", lines=["x"], mapping=str(secret))
    assert failed and "unknown mapping" in text
    patterns = json.loads(json.dumps(ACME))
    patterns["patterns"][0]["mapping"] = str(secret)
    text, failed = call("check_patterns", patterns=patterns)
    assert failed and "must be one of" in text


# --- command line ---


def run(*args, stdin=""):
    return subprocess.run([sys.executable, "-m", "syslogcef", *args], input=stdin, capture_output=True, text=True, timeout=30)


def test_command_line_session():
    result = run("--mcp", stdin='{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n')
    assert result.returncode == 0
    assert len(json.loads(result.stdout)["result"]["tools"]) == len(TOOLS)


@pytest.mark.parametrize("args, option", [(["x.log"], "PATHS"), (["--listen", "udp:5514"], "--listen"), (["-o", "x"], "--output"), (["--strict"], "--strict")])
def test_incompatible_options(args, option):
    result = run("--mcp", *args)
    assert result.returncode == 2
    assert f"--mcp cannot be combined with {option}" in result.stderr
