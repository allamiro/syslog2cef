from __future__ import annotations

import re
import socket
import threading

import pytest

from syslogcef.net import listen_lines, parse_endpoint


def test_parse_endpoint_forms():
    assert parse_endpoint("udp:514") == ("udp", "0.0.0.0", 514)
    assert parse_endpoint("tcp:5514") == ("tcp", "0.0.0.0", 5514)
    assert parse_endpoint("udp:10.0.0.5:514") == ("udp", "10.0.0.5", 514)
    for bad in ("http:80", "udp:notaport", "udp:99999", "514"):
        with pytest.raises(ValueError):
            parse_endpoint(bad)


def _run_when_ready(send_fn):
    """Return (ready_callback, thread) that fires send_fn(port) once bound."""
    started = threading.Event()
    bound = {}

    def ready(port):
        bound["port"] = port
        started.set()

    def runner():
        started.wait(5)
        send_fn(bound["port"])

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    return ready, thread


def test_udp_listener_receives_lines():
    def send(port):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(b"<166>Jan  1 12:34:56 fw1 app: one", ("127.0.0.1", port))
        sock.sendto(b"line two\nline three\n", ("127.0.0.1", port))
        sock.close()

    ready, thread = _run_when_ready(send)
    lines = list(
        listen_lines("udp", "127.0.0.1", 0, max_messages=3, ready_callback=ready)
    )
    thread.join(5)
    assert lines == ["<166>Jan  1 12:34:56 fw1 app: one", "line two", "line three"]


def test_tcp_listener_receives_lines_across_connections():
    def send(port):
        c1 = socket.create_connection(("127.0.0.1", port), timeout=5)
        c1.sendall(b"alpha\nbeta\n")
        c1.close()
        c2 = socket.create_connection(("127.0.0.1", port), timeout=5)
        c2.sendall(b"gamma without newline")
        c2.close()

    ready, thread = _run_when_ready(send)
    lines = list(
        listen_lines("tcp", "127.0.0.1", 0, max_messages=3, ready_callback=ready)
    )
    thread.join(5)
    assert sorted(lines) == ["alpha", "beta", "gamma without newline"]


def test_listener_lines_convert_end_to_end():
    from syslogcef import convert_line

    def send(port):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(
            b"<166>Jan  1 12:34:56 fw1 %ASA-6-302013: Built inbound src=1.2.3.4",
            ("127.0.0.1", port),
        )
        sock.close()

    ready, thread = _run_when_ready(send)
    lines = list(
        listen_lines("udp", "127.0.0.1", 0, max_messages=1, ready_callback=ready)
    )
    thread.join(5)
    cef = convert_line(lines[0])
    assert cef.startswith("CEF:0|Cisco|ASA|")


# --- forwarding ---------------------------------------------------------------

def test_create_sender_parses_targets():
    from syslogcef.net import SyslogSender, create_sender

    s = create_sender("udp://siem.example.com:514")
    assert isinstance(s, SyslogSender) and s.proto == "udp" and s.port == 514
    s.close()
    for bad in ("udp://nohost", "ftp://x:1", "kafka://broker:9092"):
        with pytest.raises(ValueError):
            create_sender(bad)


def test_udp_sender_delivers_to_listener():
    from syslogcef.net import create_sender

    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(5)
    port = rx.getsockname()[1]
    sender = create_sender(f"udp://127.0.0.1:{port}")
    sender.send("CEF:0|Cisco|ASA|auto|x|y|2|src=1.2.3.4")
    data, _ = rx.recvfrom(65535)
    sender.close()
    rx.close()
    assert data.decode() == "CEF:0|Cisco|ASA|auto|x|y|2|src=1.2.3.4"


def test_tcp_sender_delivers_newline_delimited():
    from syslogcef.net import create_sender

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(5)
    port = srv.getsockname()[1]

    sender = create_sender(f"tcp://127.0.0.1:{port}")
    sender.send("record one")
    conn, _ = srv.accept()
    conn.settimeout(5)
    sender.send("record two")
    sender.close()
    received = b""
    while b"two\n" not in received:
        received += conn.recv(1024)
    conn.close()
    srv.close()
    assert received == b"record one\nrecord two\n"


def test_rate_limiter_paces_sends():
    from syslogcef.net import RateLimiter

    sleeps = []
    clock_value = [0.0]

    def clock():
        return clock_value[0]

    def sleep(seconds):
        sleeps.append(seconds)
        clock_value[0] += seconds

    limiter = RateLimiter(10, clock=clock, sleep=sleep)  # 0.1s interval
    for _ in range(3):
        limiter.wait()
    assert sum(sleeps) == pytest.approx(0.2, abs=0.01)


def test_kafka_sender_uses_injected_producer():
    from syslogcef.net import KafkaSender

    class FakeProducer:
        def __init__(self):
            self.sent = []
            self.flushed = False

        def send(self, topic, payload):
            self.sent.append((topic, payload))

        def flush(self):
            self.flushed = True

    producer = FakeProducer()
    sender = KafkaSender("broker:9092", "cef-events", producer=producer)
    sender.send("CEF:0|a|b|1|c|d|5|")
    sender.close()
    assert producer.sent == [("cef-events", b"CEF:0|a|b|1|c|d|5|")]
    assert producer.flushed


# --- round-2 review findings --------------------------------------------------

def test_tcp_flood_without_newline_drops_connection(monkeypatch):
    import syslogcef.net as net

    monkeypatch.setattr(net, "MAX_TCP_BUFFER", 4096)

    def send(port):
        flood = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            flood.sendall(b"x" * 20000)  # no newline: must be dropped, not buffered
        except OSError:
            pass
        finally:
            flood.close()
        good = socket.create_connection(("127.0.0.1", port), timeout=5)
        good.sendall(b"legit line\n")
        good.close()

    ready, thread = _run_when_ready(send)
    lines = list(
        listen_lines("tcp", "127.0.0.1", 0, max_messages=1, ready_callback=ready)
    )
    thread.join(5)
    assert lines == ["legit line"]


def test_rate_limiter_keeps_spacing_after_falling_behind():
    from syslogcef.net import RateLimiter

    clock_value = [0.0]
    sleeps = []

    def clock():
        return clock_value[0]

    def sleep(seconds):
        sleeps.append(seconds)
        clock_value[0] += seconds

    limiter = RateLimiter(1, clock=clock, sleep=sleep)  # 1s interval
    limiter.wait()          # t=0, no sleep
    clock_value[0] = 5.0    # long processing pause
    limiter.wait()          # behind schedule: no sleep, but next slot = 6.0
    limiter.wait()          # must sleep a full interval, not send immediately
    assert sleeps == [1.0]


def test_eps_zero_is_rejected():
    from syslogcef.net import create_sender

    with pytest.raises(ValueError):
        create_sender("udp://127.0.0.1:5514", eps=0)
    with pytest.raises(ValueError):
        create_sender("udp://127.0.0.1:5514", eps=-5)


def test_kafka_async_failure_surfaces():
    from syslogcef.net import KafkaSender

    class FakeFuture:
        def __init__(self):
            self.errbacks = []

        def add_errback(self, fn):
            self.errbacks.append(fn)

    class FakeProducer:
        def __init__(self):
            self.futures = []

        def send(self, topic, payload):
            fut = FakeFuture()
            self.futures.append(fut)
            return fut

        def flush(self):
            pass

    producer = FakeProducer()
    sender = KafkaSender("broker:9092", "t", producer=producer)
    sender.send("record one")
    producer.futures[0].errbacks[0](RuntimeError("broker down"))
    with pytest.raises(ConnectionError):
        sender.send("record two")
    with pytest.raises(ConnectionError):
        sender.close()


def test_tcp_records_queued_while_consumer_stalls_are_not_reaped(monkeypatch):
    # Review on #95: last_seen cannot advance while the generator is
    # suspended, so a slow consumer must not make a client that sent
    # records during the stall look idle and get closed with them unread.
    import time

    import syslogcef.net as net

    monkeypatch.setattr(net, "TCP_IDLE_TIMEOUT", 0.2)
    first_received = threading.Event()
    client = {}

    def send(port):
        conn = socket.create_connection(("127.0.0.1", port), timeout=5)
        client["conn"] = conn
        conn.sendall(b"first\n")
        first_received.wait(5)
        conn.sendall(b"second\n")

    ready, thread = _run_when_ready(send)
    gen = listen_lines("tcp", "127.0.0.1", 0, max_messages=2, ready_callback=ready)
    lines = [next(gen)]
    first_received.set()
    time.sleep(0.6)  # consumer stalls past the idle timeout
    result = {}

    def consume():
        result["lines"] = list(gen)

    reader = threading.Thread(target=consume, daemon=True)
    reader.start()
    reader.join(5)
    thread.join(5)
    client["conn"].close()

    assert lines + result.get("lines", []) == ["first", "second"]


# --- syslog header ------------------------------------------------------------

def _utc(ms):
    from datetime import datetime, timezone

    when = datetime.fromtimestamp(ms / 1000, timezone.utc)
    return f"{'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()[when.month - 1]} {when.day:2d} {when:%H:%M:%S}"


def test_syslog_header_states_time_and_host_of_the_event():
    from syslogcef.net import with_syslog_header

    record = "CEF:0|V|P|1|id|name|3|msg=x rt=1767697673000 shost=srv1 dvchost=fw1"
    assert with_syslog_header(record) == f"<134>{_utc(1767697673000)} fw1 {record}"
    record = "CEF:0|V|P|1|id|name|3|shost=2001:db8::1 rt=1767697673000"
    assert with_syslog_header(record) == f"<134>{_utc(1767697673000)} 2001:db8::1 {record}"


@pytest.mark.parametrize("rt, stamp", [
    ("916657673000", "Jan 18 11:07:53"), ("1767697673", "Jan  6 11:07:53"),
    ("1767697673000999", "Jan  6 11:07:53"), ("1767697673000999999", "Jan  6 11:07:53"),
    ("1767743999999999999", "Jan  6 23:59:59"), ("1767743999999999", "Jan  6 23:59:59"), ("1767743999999", "Jan  6 23:59:59"),
    ("Jan 18 2026 11:07:53", "Jan 18 11:07:53"), ("Jan 18 11:07:53.250", "Jan 18 11:07:53"),
    ("Jan 18 2026 11:07:53 UTC", "Jan 18 11:07:53"), ("Jan 1 2026 01:07:53 GMT+02:00", "Dec 31 23:07:53"),
    ("Jan 18 2026 11:07:53.250 GMT-5:30", "Jan 18 16:37:53"), ("Jan 18 2026 11:07:53 CEST", "Jan 18 11:07:53"),
])
def test_syslog_header_reads_every_form_of_time(rt, stamp):
    from syslogcef.net import with_syslog_header

    for record in (f"CEF:0|V|P|1|id|name|3|rt={rt} dvchost=fw1", f"CEF:0|V|P|1|id|name|3|dvchost=fw1 rt={rt}"):
        assert with_syslog_header(record) == f"<134>{stamp} fw1 {record}"


def test_syslog_header_without_time_or_host(monkeypatch):
    from syslogcef.net import with_syslog_header

    monkeypatch.setattr(socket, "gethostname", lambda: "relay1")
    for extensions in ("msg=x", "rt=yesterday dvchost=two words", "rt=9999999999999999999", "dvchost=a\\=b", ""):
        line = with_syslog_header(f"CEF:0|V|P|1|id|name|3|{extensions}")
        assert re.match(r"<134>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d relay1 CEF:0\|", line), line


def test_log_text_cannot_choose_the_syslog_header():
    from syslogcef import convert_line
    from syslogcef.net import with_syslog_header

    text = "a | dvchost=evil rt=1000000000000 | shost=evil rt=1000000000000 x"
    cef = convert_line(f"<13>Jan  6 11:07:53 srv1 app[1]: {text}")
    # The very time and host of the original line.
    assert with_syslog_header(cef).startswith("<134>Jan  6 11:07:53 srv1 CEF:0|")


def test_udp_sender_adds_the_syslog_header():
    from syslogcef.net import create_sender

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rx:
        rx.bind(("127.0.0.1", 0))
        rx.settimeout(5)
        sender = create_sender(f"udp://127.0.0.1:{rx.getsockname()[1]}", syslog_header=True)
        try:
            sender.send("CEF:0|V|P|1|id|name|3|rt=1767697673000 dvchost=fw1")
            received = rx.recv(65535).decode()
        finally:
            sender.close()
    assert received == f"<134>{_utc(1767697673000)} fw1 CEF:0|V|P|1|id|name|3|rt=1767697673000 dvchost=fw1"
