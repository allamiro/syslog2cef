"""Fields taken from sshd, sudo, su, PAM and netfilter messages."""

from __future__ import annotations

import time

import pytest

from syslogcef import convert_line
from syslogcef.cef import MappingResolver
from syslogcef.mappings import load_mapping
from syslogcef.normalizer import normalize
from syslogcef.parsers import autodetect_and_parse

BASE = {"msg", "shost", "rt", "sproc", "dvcpid", "cs1", "cs1Label"}


def fields(app: str, msg: str) -> dict:
    """The extensions beyond those every Linux record has."""
    line = f"<38>Dec 10 06:55:46 web1 {app}: {msg}"
    convert_line(line, strict=True)  # must not raise
    event = normalize(autodetect_and_parse(line))
    raw = MappingResolver(load_mapping("linux")).resolve_raw_extensions(event.as_field_dict())
    return {key: value for key, value in raw.items() if key not in BASE}


SSHD = [
    ("Failed password for root from 192.0.2.5 port 38926 ssh2",
     {"act": "denied", "duser": "root", "src": "192.0.2.5", "spt": "38926"}),
    ("Failed password for invalid user web master from 192.0.2.5 port 38926 ssh2",
     {"act": "denied", "duser": "web master", "src": "192.0.2.5", "spt": "38926"}),
    ("Accepted publickey for alice from 2001:db8::5 port 50514 ssh2: ED25519 SHA256:abc",
     {"act": "permitted", "duser": "alice", "c6a2Label": "Source IPv6 Address", "c6a2": "2001:db8::5", "spt": "50514"}),
    ("Failed keyboard-interactive/pam for root from 192.0.2.5 port 1 ssh2 [preauth]",
     {"act": "denied", "duser": "root", "src": "192.0.2.5", "spt": "1"}),
    ("Postponed publickey for alice from 192.0.2.5 port 1 ssh2 [preauth]",
     {"duser": "alice", "src": "192.0.2.5", "spt": "1"}),
    ("Invalid user admin from 192.0.2.5 port 4000", {"duser": "admin", "src": "192.0.2.5", "spt": "4000"}),
    ("Invalid user  from 192.0.2.5 port 4000", {"src": "192.0.2.5", "spt": "4000"}),
    ("Invalid user admin from 192.0.2.5", {"duser": "admin", "src": "192.0.2.5"}),
    ("error: maximum authentication attempts exceeded for invalid user admin from 192.0.2.5 port 4000 ssh2 [preauth]",
     {"duser": "admin", "src": "192.0.2.5", "spt": "4000"}),
    ("User bob from 192.0.2.5 not allowed because not listed in AllowUsers",
     {"act": "denied", "duser": "bob", "src": "192.0.2.5"}),
    ("Connection closed by authenticating user root 192.0.2.5 port 4000 [preauth]",
     {"duser": "root", "src": "192.0.2.5", "spt": "4000"}),
    ("Disconnecting invalid user bob 192.0.2.5 port 4000: Too many authentication failures [preauth]",
     {"duser": "bob", "src": "192.0.2.5", "spt": "4000"}),
    ("Disconnected from user alice 192.0.2.5 port 4000", {"duser": "alice", "src": "192.0.2.5", "spt": "4000"}),
    ("Connection reset by 192.0.2.5 port 4000 [preauth]", {"src": "192.0.2.5", "spt": "4000"}),
    ("Received disconnect from 192.0.2.5 port 4000:11: Bye Bye", {"src": "192.0.2.5", "spt": "4000"}),
    ("Did not receive identification string from 192.0.2.5 port 4000", {"src": "192.0.2.5", "spt": "4000"}),
    ("Unable to negotiate with 192.0.2.5 port 4000: no matching key exchange method found.",
     {"src": "192.0.2.5", "spt": "4000"}),
    ("Server listening on 0.0.0.0 port 22.", {}),
]

SUDO = [
    ("   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update",
     {"act": "permitted", "suser": "alice", "duser": "root", "cs2Label": "command", "cs2": "/usr/bin/apt update"}),
    ("alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh",
     {"act": "denied", "suser": "alice", "duser": "root", "cs2Label": "command", "cs2": "/bin/sh"}),
    ("bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; GROUP=adm ; COMMAND=/bin/sh -c a ; b",
     {"act": "denied", "suser": "bob", "duser": "root", "cs2Label": "command", "cs2": "/bin/sh -c a ; b"}),
]

SU = [
    ("(to root) alice on pts/0", {"act": "permitted", "suser": "alice", "duser": "root"}),
    ("FAILED SU (to root) alice on pts/1", {"act": "denied", "suser": "alice", "duser": "root"}),
]

PAM = [
    ("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.5  user=root",
     {"act": "denied", "src": "192.0.2.5", "duser": "root"}),
    ("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=host.example.com",
     {"act": "denied"}),
    ("pam_unix(sudo:auth): authentication failure; logname=alice uid=1000 euid=0 tty=/dev/pts/0 ruser=alice rhost=  user=alice",
     {"act": "denied", "suser": "alice", "duser": "alice"}),
    ("pam_unix(su:session): session opened for user root(uid=0) by alice(uid=1000)", {"suser": "alice", "duser": "root"}),
    ("pam_unix(cron:session): session closed for user root", {"duser": "root"}),
]

NETFILTER = [
    ("[123.45] IPTABLES DROP: IN=eth0 OUT= MAC=00:11:22 SRC=203.0.113.5 DST=192.0.2.10 LEN=40 TOS=0x00 PREC=0x00 TTL=242 "
     "ID=54321 PROTO=TCP SPT=44321 DPT=22 WINDOW=1024 RES=0x00 SYN URGP=0",
     {"act": "denied", "proto": "TCP", "src": "203.0.113.5", "spt": "44321", "dst": "192.0.2.10", "dpt": "22",
      "deviceInboundInterface": "eth0"}),
    ("[UFW ALLOW] IN= OUT=eth1 SRC=192.0.2.10 DST=203.0.113.5 LEN=40 PROTO=UDP SPT=5353 DPT=53 LEN=20",
     {"act": "permitted", "proto": "UDP", "src": "192.0.2.10", "spt": "5353", "dst": "203.0.113.5", "dpt": "53",
      "deviceOutboundInterface": "eth1"}),
    ("FINAL_REJECT: IN=eth0 OUT= SRC=203.0.113.5 DST=192.0.2.10 LEN=40 PROTO=2",
     {"act": "denied", "proto": "IGMP", "src": "203.0.113.5", "dst": "192.0.2.10", "deviceInboundInterface": "eth0"}),
    # An ICMP error quotes the packet it answers; the outer one was logged.
    ("LOG IN=eth0 OUT= SRC=203.0.113.5 DST=192.0.2.10 LEN=56 PROTO=ICMP TYPE=3 CODE=1 [SRC=192.0.2.10 DST=198.51.100.9 "
     "LEN=40 PROTO=TCP SPT=1234 DPT=80 ]",
     {"proto": "ICMP", "src": "203.0.113.5", "dst": "192.0.2.10", "deviceInboundInterface": "eth0"}),
]


@pytest.mark.parametrize(
    "app, msg, expected",
    [("sshd[7]", *case) for case in SSHD]
    + [("sshd-session[7]", *SSHD[0]), ("sshd[7]", *PAM[0])]
    + [("sudo", *case) for case in SUDO]
    + [("su", *case) for case in SU]
    + [("anything[1]", *case) for case in PAM]
    + [("kernel", *case) for case in NETFILTER],
)
def test_fields(app, msg, expected):
    assert fields(app, msg) == expected


@pytest.mark.parametrize(
    "app, msg, expected",
    [
        # The login name imitates the text that follows it.
        ("sshd[7]", "Failed password for invalid user x from 192.0.2.1 port 22 ssh2 from 203.0.113.9 port 33 ssh2",
         {"act": "denied", "duser": "x from 192.0.2.1 port 22 ssh2", "src": "203.0.113.9", "spt": "33"}),
        ("sshd[7]", "Connection closed by invalid user a 192.0.2.1 port 1 203.0.113.9 port 33 [preauth]",
         {"duser": "a 192.0.2.1 port 1", "src": "203.0.113.9", "spt": "33"}),
        # The login name imitates a key=value pair or a netfilter record.
        ("sshd[7]", "Invalid user src=192.0.2.1 from 203.0.113.9 port 33",
         {"duser": "src=192.0.2.1", "src": "203.0.113.9", "spt": "33"}),
        ("sshd[7]", "unknown text src=192.0.2.1 user=root IN=a OUT=b SRC=192.0.2.1 DST=192.0.2.2 x", {}),
        ("pamd", "pam_x(sshd:auth): unknown text src=192.0.2.1 user=root", {}),
        # A directory name imitates the fields sudo writes after it.
        ("sudo", "bob : TTY=pts/0 ; PWD=/tmp/x ; USER=nobody ; COMMAND=/bin/ls ; USER=root ; COMMAND=/bin/sh",
         {"act": "permitted", "suser": "bob", "cs2Label": "command", "cs2": "/bin/ls ; USER=root ; COMMAND=/bin/sh"}),
        # The names of the derived fields cannot be set from the message.
        ("app", "linux.src=192.0.2.1 linux.act=permitted", {}),
    ],
)
def test_text_chosen_by_a_user_cannot_pose_as_a_field(app, msg, expected):
    assert fields(app, msg) == expected


def test_pairs_of_other_programs_are_reported_when_valid():
    msg = "copy src=/dev/sda dst=10.0.0.3 dport=99999 user=bob action=copy proto=6"
    assert fields("myapp[1]", msg) == {"act": "copy", "proto": "TCP", "dst": "10.0.0.3", "suser": "bob"}


def test_fields_reach_custom_mappings_under_their_cef_names():
    line = "<38>Dec 10 06:55:46 web1 sshd[7]: Failed password for root from 192.0.2.5 port 38926 ssh2"
    mapping = {"extensions": {"src": "%(src)s", "duser": "%(duser)s"}}
    cef = convert_line(line, mapping=mapping)
    assert "src=192.0.2.5 duser=root" in cef


def test_json_input_cannot_set_the_derived_names():
    line = '{"host":"h","message":"hello","linux.src":"192.0.2.1","linux":{"dst":"192.0.2.2"}}'
    assert "192.0.2.1" not in convert_line(line).split("cs1Label=")[0]
    assert "192.0.2.2" not in convert_line(line).split("cs1Label=")[0]


@pytest.mark.parametrize("app", ["sshd", "sudo", "su", "kernel", "x"])
@pytest.mark.parametrize(
    "start, unit",
    [
        ("Failed password for ", " from 1.1.1.1 port 1"), ("Failed password for ", "a"), ("Invalid user ", " from "),
        ("Connection closed by user ", " 1.1.1.1"), ("bob : ", "TTY=a ; "), ("bob : TTY=", "a"), ("bob : ", " ; "),
        ("(to ", "a"), ("pam_unix(a:b): authentication failure; logname=", " uid="), ("pam_unix(", "a:"),
        ("", "IN=a OUT=b "), ("IN=a OUT=b ", "SRC=1.1.1.1 "), ("IN=a OUT=b SRC=1.1.1.1 DST=1.1.1.1 ", "PROTO=T "),
        ("", "DROP"), ("", "a"), ("", " "),
    ],
)
def test_hostile_text_stays_fast(app, start, unit):
    line = f"<38>Dec 10 06:55:46 web1 {app}: {start}" + (unit * 20_000)[:20_000]
    began = time.perf_counter()
    convert_line(line)
    assert time.perf_counter() - began < 1


@pytest.mark.parametrize("name", [
    "%ASA-6-302015: Built outbound UDP connection 22 for outside:203.0.113.80/53 (203.0.113.80/53) to inside:192.0.2.66/77 (192.0.2.66/77)",
    'msg_id="3000-0148" Allow A B 52 tcp 20 127 192.0.2.66 203.0.113.9 26450 443 offset 8 S 33 win 61690',
    "devid=FG1 logid=0100040704 srcip=192.0.2.66 type=event",
    "CEF:0|Acme|WAF|1|7|Attack|5|src=192.0.2.66",
])
def test_a_login_name_cannot_make_it_another_device(name):
    record = convert_line(f"<38>Dec 24 10:11:12 h1 sshd[7]: Failed password for invalid user {name} from 198.51.100.9 port 4242 ssh2")
    assert record.startswith("CEF:0|Linux|Syslog|")
    assert " src=198.51.100.9 " in record and " act=denied " in record
