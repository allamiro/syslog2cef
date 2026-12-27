"""--listen tls: and --send tls://, with the certificates of tests/tls."""
from __future__ import annotations

import socket
import ssl
import struct
import threading
import time
from pathlib import Path

import pytest

import syslogcef.net as net
from syslogcef.cli import main
from syslogcef.net import SendError, SyslogSender, create_sender, listen_lines
from syslogcef.tls import client_context, server_context

CERTS = Path(__file__).parent / "tls"
ROOT, INTERMEDIATE = str(CERTS / "root.pem"), str(CERTS / "intermediate.pem")
RECEIVER = (str(CERTS / "receiver.pem"), str(CERTS / "receiver.key"))
MISNAMED = (str(CERTS / "misnamed.pem"), str(CERTS / "misnamed.key"))
SENDER = (str(CERTS / "sender.pem"), str(CERTS / "sender.key"))
OUTSIDER = str(CERTS / "outsider.pem")


class Receiver:
    """A listener in a thread that collects what it yields."""

    def __init__(self, count, cert=RECEIVER, ca=None, **options):
        self.lines = []
        self._ready = threading.Event()
        self._count = count
        self._options = dict(tls=server_context(*cert, ca=ca), **options)
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        assert self._ready.wait(5)

    def _run(self):
        def ready(port):
            self.port = port
            self._ready.set()

        for line in listen_lines("tls", "127.0.0.1", 0, max_messages=self._count, ready_callback=ready, **self._options):
            self.lines.append(line)

    def result(self):
        self._thread.join(10)
        assert not self._thread.is_alive(), f"received only {self.lines}"
        return self.lines


def send(port, *records, host="localhost", **options):
    sender = create_sender(f"tls://{host}:{port}", tls=client_context(**options))
    try:
        for record in records:
            sender.send(record)
    finally:
        sender.close()


@pytest.fixture
def no_delays(monkeypatch):
    monkeypatch.setattr(SyslogSender, "RETRY_DELAYS", ())


# --- who is trusted -----------------------------------------------------------

@pytest.mark.parametrize("host", ["localhost", "127.0.0.1"])
def test_records_arrive_when_everything_is_verified(host):
    receiver = Receiver(2, ca=ROOT)
    send(receiver.port, "one", "zwei ü", host=host, ca=ROOT, cert=SENDER[0], key=SENDER[1])
    assert receiver.result() == ["one", "zwei ü"]


def test_the_authorities_may_be_given_without_their_root():
    if not hasattr(ssl, "VERIFY_X509_PARTIAL_CHAIN"):
        pytest.skip("this Python cannot stop at an intermediate authority")
    receiver = Receiver(1)
    send(receiver.port, "one", ca=INTERMEDIATE)
    assert receiver.result() == ["one"]


@pytest.mark.parametrize("options", [
    {"ca": str(CERTS / "outsider.pem")},  # another authority
    {},                                   # those of the system
])
def test_an_unknown_authority_is_refused(no_delays, options):
    receiver = Receiver(1)
    with pytest.raises(SendError, match="(?i)certificate verify failed"):
        send(receiver.port, "secret", **options)
    send(receiver.port, "end", verify="none")
    assert receiver.result() == ["end"]


def test_the_host_name_is_checked_unless_told_otherwise(no_delays):
    receiver = Receiver(2, cert=MISNAMED)
    with pytest.raises(SendError, match="(?i)certificate"):
        send(receiver.port, "secret", ca=ROOT)
    send(receiver.port, "chain only", ca=ROOT, verify="ca")
    send(receiver.port, "nothing", verify="none")
    assert receiver.result() == ["chain only", "nothing"]


def test_chain_only_still_refuses_an_unknown_authority(no_delays):
    receiver = Receiver(1, cert=(OUTSIDER, None))
    with pytest.raises(SendError, match="(?i)certificate verify failed"):
        send(receiver.port, "secret", ca=ROOT, verify="ca")
    send(receiver.port, "end", verify="none")
    assert receiver.result() == ["end"]


def test_chain_only_needs_the_authority_to_be_named():
    # Any certificate of any public authority would pass, for any host.
    with pytest.raises(ValueError, match="--send-verify ca requires --send-ca"):
        client_context(verify="ca")


def test_the_name_in_the_subject_alone_is_not_enough(no_delays):
    if not getattr(ssl, "HAS_NEVER_CHECK_COMMON_NAME", False):
        pytest.skip("this Python cannot leave the common name out")
    nameless = str(CERTS / "nameless.pem")
    receiver = Receiver(1, cert=(nameless, None))
    with pytest.raises(SendError, match="(?i)certificate"):
        send(receiver.port, "secret", ca=nameless)
    send(receiver.port, "chain only", ca=nameless, verify="ca")
    assert receiver.result() == ["chain only"]


@pytest.mark.parametrize("identity", [{}, {"cert": OUTSIDER}])
@pytest.mark.parametrize("version", ["TLSv1_2", "TLSv1_3"])
def test_a_sender_without_a_valid_certificate_learns_it(no_delays, caplog, identity, version):
    if version == "TLSv1_3" and not ssl.HAS_TLSv1_3:
        pytest.skip("this Python has no TLS 1.3")
    receiver = Receiver(1, ca=ROOT)
    context = client_context(ca=ROOT, **identity)
    context.maximum_version = ssl.TLSVersion[version]
    sender = create_sender(f"tls://localhost:{receiver.port}", tls=context)
    # In TLS 1.3 the refusal arrives after the handshake. The record must not
    # count as delivered.
    with pytest.raises(SendError):
        sender.send("not from us")
    sender.close()
    send(receiver.port, "end", ca=ROOT, cert=SENDER[0], key=SENDER[1])
    assert receiver.result() == ["end"]
    assert "without a valid TLS handshake" in caplog.text


# --- the receiver under trouble -----------------------------------------------

def test_a_silent_or_plain_client_does_not_hold_up_the_others(monkeypatch, caplog):
    monkeypatch.setattr(net, "TLS_HANDSHAKE_TIMEOUT", 0.5)
    receiver = Receiver(2)
    silent = socket.create_connection(("127.0.0.1", receiver.port), timeout=5)
    plain = socket.create_connection(("127.0.0.1", receiver.port), timeout=5)
    plain.sendall(b"<13>not encrypted\n")
    send(receiver.port, "one", ca=ROOT)
    assert silent.recv(1) == b""  # closed after the time limit
    send(receiver.port, "two", ca=ROOT)
    assert receiver.result() == ["one", "two"]
    assert caplog.text.count("without a valid TLS handshake") == 1
    silent.close()
    plain.close()


def test_long_records_and_many_of_them_arrive_whole():
    records = [f"{n} " + "x" * 40_000 for n in range(40)]
    receiver = Receiver(len(records))
    send(receiver.port, *records, ca=ROOT)
    assert receiver.result() == records


def test_a_sender_reconnects_after_a_restart():
    first = Receiver(1)
    sender = create_sender(f"tls://localhost:{first.port}", tls=client_context(ca=ROOT))
    sender.send("one")
    assert first.result() == ["one"]
    second = Receiver(1)
    sender.port = second.port
    sender.send("two")
    sender.close()
    assert second.result() == ["two"]


def test_senders_are_filtered_before_the_handshake(no_delays):
    receiver = Receiver(1, allow_from=["192.0.2.0/24"])
    with pytest.raises(SendError):
        send(receiver.port, "one", ca=ROOT)
    assert receiver.lines == []


@pytest.mark.parametrize("cut_by", ["end", "reset"])
def test_a_cut_connection_leaves_no_half_message(cut_by):
    receiver = Receiver(3)
    context = client_context(ca=ROOT)

    def connect():
        return context.wrap_socket(socket.create_connection(("127.0.0.1", receiver.port), timeout=5), server_hostname="localhost")

    # Without the closing message of TLS, as somebody on the way would do it.
    cut = connect()
    cut.sendall(b"<13>whole\n")
    limit = time.monotonic() + 5
    while not receiver.lines and time.monotonic() < limit:
        time.sleep(0.01)
    cut.sendall(b"<13>only the sta")
    if cut_by == "end":
        cut.shutdown(socket.SHUT_WR)  # the end of TCP only
    else:
        cut.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        cut.close()
    ended = connect()
    ended.sendall(b"<13>also whole\n<13>last")
    try:
        ended.unwrap()
    except OSError:
        pass  # the receiver need not answer
    ended.close()
    assert receiver.result() == ["<13>whole", "<13>also whole", "<13>last"]
    cut.close()


def test_the_end_of_a_connection_is_never_guessed():
    # Python 3.9 and 3.10 ask OpenSSL 3 to take a connection that just ends
    # for one that was closed properly.
    for context in (server_context(*RECEIVER), client_context(ca=ROOT)):
        assert not context.options & getattr(ssl, "OP_IGNORE_UNEXPECTED_EOF", 0)


# --- messages that state their length (RFC 5425, RFC 6587) --------------------

def counted(text):
    raw = text.encode("utf-8")
    return str(len(raw)).encode() + b" " + raw


def test_counted_messages_need_no_newline():
    data = counted("<13>one ü") + counted("<13>two") + b"<13>three\n" + counted("<13>four")
    assert net._split_messages(data) == (["<13>one ü".encode(), b"<13>two", b"<13>three", b"<13>four"], b"")
    assert net._split_messages(counted("<13>a\nb") + b"<13>c\n") == ([b"<13>a\nb", b"<13>c"], b"")


def test_a_counted_message_keeps_its_line_breaks():
    from syslogcef import convert_line

    text = "<34>1 2026-10-11T22:14:15.003Z web1 app 77 - - Traceback:\n  File x, line 1\r\n"
    receiver = Receiver(2)
    raw = client_context(ca=ROOT).wrap_socket(socket.create_connection(("127.0.0.1", receiver.port)), server_hostname="localhost")
    raw.sendall(counted(text) + counted("<13>next"))
    raw.close()
    first, second = receiver.result()
    assert (first, second) == (text.rstrip(), "<13>next")
    record = convert_line(first)
    assert "\n" not in record
    assert "|msg=Traceback:\\n  File x, line 1 shost=web1 " in record and " sproc=app " in record


def test_an_unfinished_counted_message_is_discarded():
    lines = []

    def send(port):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as cut:
            cut.sendall(b"100 <13>1 2026-12-27T00:00:00Z host app - - - truncated")
        with socket.create_connection(("127.0.0.1", port), timeout=5) as plain:
            plain.sendall(b"<13>a line without its newline")

    def ready(port):
        threading.Thread(target=send, args=(port,), daemon=True).start()

    for line in listen_lines("tcp", "127.0.0.1", 0, max_messages=1, ready_callback=ready):
        lines.append(line)
    assert lines == ["<13>a line without its newline"]


def test_a_counted_message_is_complete_only_with_its_last_byte():
    data = counted("<13>one") + counted("<13>two")
    for cut in range(len(data) + 1):
        first, rest = net._split_messages(data[:cut])
        second, rest = net._split_messages(rest + data[cut:])
        assert (first + second, rest) == ([b"<13>one", b"<13>two"], b"")


@pytest.mark.parametrize("line", [b"2026 a year", b"12 <", b"0 <13>x", b"83 apples", b"5 <b>bold</b>", b"7 <1234>x"])
def test_other_lines_that_start_with_a_number_end_with_a_newline(line):
    if line == b"12 <":
        assert net._split_messages(line + b"13>1234567") == ([], b"12 <13>1234567")
        return
    assert net._split_messages(line + b"\nnext\n") == ([line, b"next"], b"")


def test_messages_are_the_same_however_they_are_cut():
    data = (
        counted("<13>one") + b"<13>two\r\n" + b"\n" + counted("<13>three\nwith a line break") + b"12 <b> is no length\n"
        + "<13>fünf\n".encode() + b"7 apples\n" + counted("<13>" + "x" * 300) + b"<13>" + b"y" * 300 + b"\n<13>rest"
    )
    whole = net._split_messages(data)
    assert len(whole[0]) == 9 and whole[1] == b"<13>rest"
    for size in (1, 2, 3, 7, 64):
        pending = net._Pending()
        messages = [bytes(m) for start in range(0, len(data), size) for m in pending.take(data[start:start + size])]
        assert (messages, bytes(pending.data)) == whole


@pytest.mark.parametrize("start", [b"<13>", b"1000000 <13>"])
def test_a_long_message_is_not_read_again_with_every_byte(start):
    # Otherwise a few connections that send single bytes of a long message
    # take the receiver from all the others.
    pending = net._Pending()
    pending.take(start + b"x" * 800_000)
    began = time.process_time()
    for _ in range(100_000):
        assert pending.take(b"x") == []
    assert time.process_time() - began < 2  # it was 20 seconds and more


def test_small_tls_records_make_one_message():
    receiver = Receiver(2)
    raw = client_context(ca=ROOT).wrap_socket(socket.create_connection(("127.0.0.1", receiver.port)), server_hostname="localhost")
    text = b"<13>" + b"abcdefghij" * 30
    for position in range(len(text)):
        raw.send(text[position:position + 1])  # a record for each byte
    raw.sendall(b"\n<13>next\n")
    assert receiver.result() == [text.decode(), "<13>next"]
    raw.close()


def test_a_stated_length_above_the_limit_closes_the_connection(caplog):
    lines = []

    def send(port):
        with socket.create_connection(("127.0.0.1", port), timeout=5) as long:
            long.sendall(counted("<13>before") + b"2000000 <13>too long\n<13>never read\n")
            assert long.recv(1) == b""  # closed by the receiver
        with socket.create_connection(("127.0.0.1", port), timeout=5) as other:
            other.sendall(b"<13>from another connection\n")

    def ready(port):
        threading.Thread(target=send, args=(port,), daemon=True).start()

    with caplog.at_level("WARNING"):
        for line in listen_lines("tcp", "127.0.0.1", 0, max_messages=2, ready_callback=ready):
            lines.append(line)
    assert lines == ["<13>before", "<13>from another connection"]
    assert "a message of 2000008 bytes is larger than 1048576" in caplog.text


def test_time_that_the_reader_took_is_not_the_clients(monkeypatch):
    # A destination that is down holds the program up. A client that was in
    # the middle of its handshake then must not be dropped for being slow.
    monkeypatch.setattr(net, "TLS_HANDSHAKE_TIMEOUT", 1.0)
    ready = threading.Event()
    lines = []

    def read():
        def started(port):
            lines.append(port)
            ready.set()

        for line in listen_lines("tls", "127.0.0.1", 0, max_messages=2, ready_callback=started, tls=server_context(*RECEIVER)):
            lines.append(line)
            if len(lines) == 2:
                time.sleep(2.5)  # busy with the first line

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    assert ready.wait(5)
    port = lines[0]
    context = client_context(ca=ROOT)
    waiting = socket.create_connection(("127.0.0.1", port), timeout=10)
    time.sleep(0.3)  # accepted, and its handshake not begun
    first = context.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=10), server_hostname="localhost")
    first.sendall(b"<13>first\n")
    time.sleep(0.3)  # the reader is busy now
    late = context.wrap_socket(waiting, server_hostname="localhost")
    late.sendall(b"<13>late\n")
    reader.join(10)
    assert lines[1:] == ["<13>first", "<13>late"]
    first.close()
    late.close()


def test_a_newline_after_a_counted_message_is_no_message():
    receiver = Receiver(2)
    raw = client_context(ca=ROOT).wrap_socket(socket.create_connection(("127.0.0.1", receiver.port)), server_hostname="localhost")
    raw.sendall(counted("<13>one") + b"\n" + counted("<13>two"))
    raw.close()
    assert receiver.result() == ["<13>one", "<13>two"]


# --- the command line ---------------------------------------------------------

@pytest.mark.parametrize("args, message", [
    (["--listen", "tls:0"], "requires --listen-cert"),
    (["--listen", "tcp:0", "--listen-cert", "x"], "--listen-cert requires --listen tls:"),
    (["--listen", "udp:0", "--listen-ca", "x"], "--listen-ca requires --listen tls:"),
    (["--send", "tcp://localhost:1", "--send-ca", "x"], "--send-ca requires --send tls:"),
    (["--send", "tcp://localhost:1", "--send-verify", "none"], "--send-verify requires --send tls:"),
    (["--send", "tls://localhost:1", "--send-verify", "maybe"], "invalid choice"),
    (["--send", "tls://localhost:1", "--send-verify", "none", "--send-ca", ROOT], "no effect"),
    (["--send", "tls://localhost:1", "--send-key", SENDER[1]], "--send-key requires --send-cert"),
    (["--send", "tls://localhost:1", "--send-verify", "ca"], "--send-verify ca requires --send-ca FILE"),
    (["--send", "tls://localhost:1", "--send-cert", SENDER[0]], "holds no private key; name the file of the key with --send-key"),
    (["--listen", "tls:0", "--listen-cert", RECEIVER[0]], "holds no private key; name the file of the key with --listen-key"),
    (["--send", "tls://localhost:1", "--send-ca", "missing.pem"], "missing.pem: No such file"),
    (["--send", "tls://localhost:1", "--send-ca", __file__], "no usable PEM data"),
    (["--listen", "tls:0", "--listen-cert", RECEIVER[0], "--listen-key", SENDER[1]], "does not belong"),
    (["--listen", "tls:0", "--listen-cert", RECEIVER[0], "--listen-key", str(CERTS / "encrypted.key")], "encrypted"),
    (["--listen", "tls:0", "--listen-cert", *RECEIVER[:1], "--listen-key", RECEIVER[1], "--listen-ca", "missing.pem"], "missing.pem"),
])
def test_wrong_options_end_before_the_output_is_opened(tmp_path, capsys, args, message):
    output = tmp_path / "events.cef"
    output.write_text("kept")
    with pytest.raises(SystemExit) as stopped:
        main([*args, "--output", str(output)])
    assert stopped.value.code == 2
    assert message in capsys.readouterr().err
    assert output.read_text() == "kept"


def test_a_file_is_sent_over_tls(tmp_path):
    log = tmp_path / "asa.log"
    log.write_text("<162>%ASA-2-106006: Deny inbound UDP from 198.51.100.7/5353 to 192.0.2.2/53 on interface outside\n")
    receiver = Receiver(1, ca=ROOT)
    assert main([
        str(log), "--send", f"tls://localhost:{receiver.port}", "--send-ca", ROOT,
        "--send-cert", SENDER[0], "--send-key", SENDER[1],
    ]) == 0
    assert receiver.result()[0].startswith("CEF:0|Cisco|ASA|")


@pytest.mark.parametrize("ca, warns", [([], True), (["--listen-ca", ROOT], False)])
def test_a_receiver_open_to_every_sender_says_so(monkeypatch, caplog, ca, warns):
    monkeypatch.setattr(net, "listen_lines", lambda *args, **options: iter(()))
    assert main(["--listen", "tls:6514", "--listen-cert", RECEIVER[0], "--listen-key", RECEIVER[1], *ca]) == 0
    assert ("Receiving from every sender" in caplog.text) is warns


def test_no_verification_is_pointed_out(tmp_path, caplog):
    receiver = Receiver(1)
    log = tmp_path / "x.log"
    log.write_text("<13>Oct 11 22:14:15 web1 app: hello\n")
    assert main([str(log), "--send", f"tls://127.0.0.1:{receiver.port}", "--send-verify", "none"]) == 0
    assert "anyone could pose as the destination" in caplog.text
    assert len(receiver.result()) == 1


def test_closing_is_quick():
    receiver = Receiver(1)
    started = time.monotonic()
    send(receiver.port, "one", ca=ROOT)
    assert receiver.result() == ["one"]
    assert time.monotonic() - started < 1.5
