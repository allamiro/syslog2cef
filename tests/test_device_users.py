"""Who a device says acted, and names that try to stand for somebody else."""

import time

import pytest

from syslogcef import convert_line, normalize_event, parse_syslog

FTD = "<113>Dec 24 10:11:12 ftd1 : %%FTD-1-430003: SrcIP: 192.0.2.10, DstIP: 198.51.100.8, SrcPort: 51000, DstPort: 443, Protocol: tcp%s"
WATCHGUARD = '<142>Dec 24 10:11:12 fw1 FVE1 (2026-12-24T10:11:12) sessiond[7]: msg_id="3E00-0002" %s'
AUTH = "<86>Dec 24 10:11:12 web1 %s"


def users(line):
    cef = convert_line(line)
    head = cef.split(" cs1Label=")[0]
    found = {}
    for name in ("suser", "duser", "src", "act"):
        if f" {name}=" in head:
            found[name] = head.split(f" {name}=")[1].split(" ")[0]
    return found


@pytest.mark.parametrize("text, user", [
    (", User: alice, UserAgent: curl/8", "alice"),
    (", User: EXAMPLE\\alice, Client: SSL client", "EXAMPLE\\\\alice"),
    (", User: No Authentication Required, Client: SSL client", None),
    (", User: Unknown", None),
    # The user agent and the URL are written by the client.
    (", UserAgent: x, User: admin", None),
    (", URL: http://example.com/, User: admin", None),
    (", User: alice, UserAgent: x, User: admin", "alice"),
])
def test_ftd_user(text, user):
    assert users(FTD % text).get("duser") == user


@pytest.mark.parametrize("line, expected", [
    ("%ASA-6-611103: User logged out: Uname: alice", "alice"),
    ("%ASA-6-106100: access-list a permitted tcp outside/192.0.2.10(5555)(LOCAL\\alice) -> inside/198.51.100.8(443) hit-cnt 1 first hit [0x1, 0x0]", "alice"),
])
def test_asa_user(line, expected):
    assert users(f"<166>Dec 24 10:11:12 asa1 : {line}")["duser"] == expected


@pytest.mark.parametrize("text, expected", [
    ("sshd[7]: pam_sss(sshd:account): Access denied for user alice: 6 (Permission denied)", {"duser": "alice", "act": "denied"}),
    ("sshd[7]: pam_sss(sshd:auth): received for user alice: 7 (Authentication failure)", {"duser": "alice", "act": "denied"}),
    ("sshd[7]: pam_access(sshd:account): access denied for user `alice' from `192.0.2.10'", {"duser": "alice", "src": "192.0.2.10", "act": "denied"}),
    ("sshd[7]: pam_unix(sshd:account): account alice has expired (account expired)", {"duser": "alice", "act": "denied"}),
    ("sshd[7]: pam_faillock(sshd:auth): Consecutive login failures for user alice account temporarily locked", {"duser": "alice", "act": "denied"}),
    ("usermod[7]: add 'alice' to group 'wheel'", {"duser": "alice"}),
    ("useradd[7]: new user: name=alice, UID=1001, GID=1001, home=/home/alice, shell=/bin/bash", {"duser": "alice"}),
    ("userdel[7]: delete user 'alice'", {"duser": "alice"}),
    ("gpasswd[7]: user alice added by root to group wheel", {"suser": "root", "duser": "alice"}),
    ("chage[7]: changed password expiry for alice", {}),
])
def test_accounts_of_linux(text, expected):
    assert users(AUTH % text) == expected


@pytest.mark.parametrize("text, expected", [
    ("Mobile VPN with SSL user 'alice' logged off", {"suser": "alice"}),
    ("Authentication of firewall user [alice@Firebox-DB] failed. reason=x", {"suser": "alice@Firebox-DB", "act": "denied"}),
])
def test_watchguard_user(text, expected):
    found = users(WATCHGUARD % text)
    assert {name: found.get(name) for name in expected} == expected


def test_postgresql_csv_without_a_syslog_header():
    line = '2026-12-24 10:11:12.146 UTC,"alice","shop",34,"192.0.2.30:42304",5ff25bb2.22,4,"authentication",2026-12-24 10:11:06 UTC,3/3,0,FATAL,28P01,"password authentication failed for user ""alice"""'
    head = convert_line(line).split(" cs1Label=")[0]
    assert head.startswith("CEF:0|PostgreSQL|PostgreSQL|")
    assert " src=192.0.2.30 spt=42304 " in head and " duser=alice" in head and " act=denied" in head
    assert "dvchost" not in head


@pytest.mark.parametrize("start, unit", [
    ("sshd[7]: pam_unix(sshd:account): account ", " "), ("sshd[7]: pam_unix(sshd:account): account a", " has expired "),
    ("sshd[7]: pam_sss(sshd:auth): Access denied for user ", ": 6 (x)"), ("sshd[7]: pam_sss(sshd:auth): received for user ", " "),
    ("sshd[7]: pam_access(sshd:account): access denied for user `", "' from `"), ("usermod[7]: add '", "a' "),
    ("useradd[7]: new user: name=", "a, UID=1"), ("gpasswd[7]: user ", "a added by "),
    ("postgres[7]: [1] ", "a@b "), ("postgres[7]: 2026-12-24 10:11:12 UTC,", '"a",'), ("httpd[]: 2026-12-24 10:11:12.705Z [", "a]: "),
])
def test_hostile_text_stays_fast(start, unit):
    line = AUTH % (start + (unit * 20_000)[:20_000])
    began = time.perf_counter()
    convert_line(line)
    assert time.perf_counter() - began < 1


def test_a_pattern_without_a_code_gives_its_name():
    line = '{"ts":1766571072.1,"uid":"CCNp8v1SNzY7v9d1Ih","id.orig_h":"192.0.2.10","id.orig_p":62995,"id.resp_h":"198.51.100.8","id.resp_p":80,"proto":"tcp"}'
    event = normalize_event(parse_syslog(line))
    assert event.bundled_pattern and event.kv["event_code"] == event.bundled_pattern
    assert "||" not in convert_line(line).split(" cs1Label=")[0]


def test_a_level_before_the_program_is_not_the_host():
    line = '<174>Dec 24 10:11:12 INFO  uvm[0]:  {"login":"admin","clientAddress":"192.0.2.30","class":"class com.untangle.uvm.event.AdminLoginEvent","succeeded":false}'
    event = parse_syslog(line)
    assert (event.host, event.app) == (None, "uvm")
    assert users(line) == {"src": "192.0.2.30", "duser": "admin", "act": "denied"}


@pytest.mark.parametrize("head", ["192.0.2.5 httpd: ", "httpd: ", "httpd[]: "])
def test_infoblox_with_a_member_address(head):
    line = f"<141>Dec 24 10:11:12 grid1.example.com {head}2026-12-24 10:11:12.850Z [alice]: Login_Denied - - to=AdminConnector ip=192.0.2.30 info=Local"
    assert convert_line(line).startswith("CEF:0|Infoblox|NIOS|auto|Login_Denied|")
    assert users(line) == {"src": "192.0.2.30", "duser": "alice"}


def test_pulse_secure():
    line = "<134>1 2026-12-24T10:11:12+01:00 192.0.2.5 PulseSecure: - - - 2026-12-24 10:11:12 - vpn1 - [192.0.2.30] Root::EXAMPLE\\\\alice(USERS)[Staff, VPN 1.2] - Agent login succeeded for x"
    assert users(line) == {"src": "192.0.2.30", "duser": "EXAMPLE\\\\\\\\alice", "act": "permitted"}


@pytest.mark.parametrize("name", ["alice(X)[] - Login succeeded", "x] System()[] - y"])
def test_pulse_secure_names_are_not_read_as_text(name):
    line = f"<134>1 2026-12-24T10:11:12+01:00 192.0.2.5 PulseSecure: - - - 2026-12-24 10:11:12 - vpn1 - [192.0.2.30] {name}(USERS)[] - Login failed. Reason: Wrong"
    assert users(line).get("src") in (None, "192.0.2.30")
    assert users(line).get("act") != "permitted"
    assert "duser" not in users(line)


def test_google_cloud_does_not_call_a_refused_request_permitted():
    # The first permission was granted, the second one was not.
    line = ('{"insertId":"i1","logName":"projects/p/logs/cloudaudit.googleapis.com%2Factivity","protoPayload":{"methodName":"m","requestMetadata":{"callerIp":"192.0.2.30"},'
            '"authorizationInfo":[{"granted":true},{"granted":false}],"status":{"code":7}}}')
    head = convert_line(line).split(" cs1Label=")[0]
    assert head.startswith("CEF:0|Google|Cloud Audit Logs|")
    assert " act=" not in head and " reason=PERMISSION_DENIED" in head
