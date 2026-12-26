"""Logins to databases: whoever types the name must not choose what is reported."""
import json
import re

import pytest

from syslogcef import convert_line


def fields(line):
    head = convert_line(line).split(" cs1Label=")[0]
    return {key: value for key, value in re.findall(r"(?:^| )(src|spt|duser|act|dst)=(\S+)", head.split(" msg=")[0] + " " + re.split(r" (?=(?:rt|src|dvchost|act|duser)=)", head, maxsplit=1)[-1])}


SQL = "2026-12-24 10:11:12.07 Logon       Login failed for user '{}'. Reason: {} [CLIENT: 192.0.2.30]"
MYSQL = "2026-12-24T10:11:12.335060Z 12 [Note] [MY-010926] [Server] Access denied for user '{}'@'192.0.2.30' (using password: YES)"
REASONS = (
    "Password did not match that for the login provided.",
    "Could not find a login matching the name provided.",
    "Failed to open the explicitly specified database 'shop'.",
)


@pytest.mark.parametrize("reason", REASONS)
def test_sql_server(reason):
    assert fields(SQL.format("alice", reason)) == {"src": "192.0.2.30", "duser": "alice", "act": "denied"}


@pytest.mark.parametrize("reason", REASONS)
@pytest.mark.parametrize("name", [
    "alice'. Reason: x. [CLIENT: 203.0.113.5]",
    "alice'. Reason: Failed to open the explicitly specified database 'b",
    "alice'. Connection made using Windows authentication. [CLIENT: 203.0.113.5] '",
    "x' succeeded for user 'alice",
    "a duser=alice src=203.0.113.5",
])
def test_sql_server_names_are_not_read_as_text(name, reason):
    found = fields(SQL.format(name, reason))
    assert found["src"] == "192.0.2.30" and found["act"] == "denied"
    assert found.get("duser") in (None, name.split()[0]) and found.get("duser") != "alice"


@pytest.mark.parametrize("name", ["alice'@'203.0.113.5' (using password: YES)", "alice'@'203.0.113.5", "x src=203.0.113.5"])
def test_mysql_names_are_not_read_as_text(name):
    found = fields(MYSQL.format(name))
    assert found["src"] == "192.0.2.30" and found["act"] == "denied" and found["duser"] != "alice"


@pytest.mark.parametrize("prefix", ["", "<29>Dec 24 10:11:12 db1 mysqld[812]: "])
@pytest.mark.parametrize("time", ["2026-12-24T10:11:12.335060Z 344 [Note] ", "2026-12-24  5:13:11 8 [Warning] ", "261224 10:11:12 [Warning] "])
def test_mysql_versions(prefix, time):
    line = f"{prefix}{time}Access denied for user 'alice'@'192.0.2.30' (using password: NO)"
    assert fields(line) == {"src": "192.0.2.30", "duser": "alice", "act": "denied"}


def test_mongodb_values_come_from_the_record_only():
    record = {"t": {"$date": "2026-12-24T10:11:12.363+00:00"}, "s": "I", "c": "ACCESS", "id": 20249, "ctx": "conn12", "msg": "Authentication failed",
              "attr": {"principalName": 'alice","remote":"203.0.113.5:1', "remote": "192.0.2.30:52114", "error": "AuthenticationFailed"}}
    found = fields(json.dumps(record))
    assert found["src"] == "192.0.2.30" and found["spt"] == "52114" and found["act"] == "denied"


@pytest.mark.parametrize("name", ["alice] [] [575802] [x", "alice", "a] [b"])
def test_vcenter_leaves_the_typed_name_of_a_failed_login_out(name):
    line = ("<14>1 2026-12-24T10:11:12Z vcenter vpxd 58650 - - Event [575802] [1-1] [2026-12-24T10:11:12Z] [vim.event.BadUsernameSessionEvent] "
            f"[error] [{name}] [] [575802] [Cannot login {name}@192.0.2.30]")
    assert "duser" not in fields(line)


def test_a_record_of_a_list_may_end_with_a_comma():
    record = '{"timestamp":"2026-12-24 10:11:12","id":2,"class":"connection","event":"connect","connection_id":42,"login":{"user":"alice","ip":"192.0.2.30"}}'
    whole, listed = (convert_line(record + end).split("|msg=")[0].split(" cs1Label=")[0] for end in ("", ","))
    assert whole == listed and whole.startswith("CEF:0|Oracle|MySQL|") and "duser=alice" in whole


@pytest.mark.parametrize("start", ["AdminIPAddress=192.0.2.30", " AdminIPAddress=192.0.2.30", "ce.johnson, AdminIPAddress=192.0.2.30"])
def test_later_parts_of_a_cisco_ise_message(start):
    line = f"<181>Dec 24 10:11:12 ise1 CISE_Administrative_and_Operational_Audit 0000001486 2 1 {start}, AdminName=alice, OperationMessageText=User logged out,"
    assert convert_line(line).startswith("CEF:0|Cisco|ISE|") and fields(line)["src"] == "192.0.2.30"
