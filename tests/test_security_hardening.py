"""Security-hardening regressions (private review items):

- The TCP listener caps total concurrent connections and closes idle
  ones, so many-but-well-behaved clients cannot exhaust memory or
  descriptors in aggregate.
- NUL bytes are stripped from every CEF extension value (not just msg),
  so an embedded NUL in the raw event's cs1 field cannot truncate or
  confuse downstream consumers.
"""

from __future__ import annotations

import socket
import threading

import syslogcef.net as net
from syslogcef import convert_line
from syslogcef.net import listen_lines
from syslogcef.utils import cef_escape


def _ready_pair(send_fn):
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


# ---- NUL stripping -------------------------------------------------------

def test_cef_escape_strips_nul():
    assert "\x00" not in cef_escape("before\x00after")


def test_raw_event_nul_absent_from_cef_output():
    cef = convert_line("plain\x00message body")

    assert "\x00" not in cef
    # cs1 carries the raw event; it must be NUL-free too.
    assert "cs1=" in cef


# ---- TCP aggregate limits ------------------------------------------------

def test_aggregate_limits_are_configured():
    # The listener must carry a finite connection cap and a positive
    # idle timeout — the aggregate-exhaustion guards from the review.
    assert isinstance(net.MAX_TCP_CONNECTIONS, int) and net.MAX_TCP_CONNECTIONS > 0
    assert isinstance(net.TCP_IDLE_TIMEOUT, float) and net.TCP_IDLE_TIMEOUT > 0


def test_tcp_still_delivers_with_cap_in_place(monkeypatch):
    # A tight cap must not break normal delivery for connections within
    # it (regression guard: the cap/reap bookkeeping stays consistent).
    monkeypatch.setattr(net, "MAX_TCP_CONNECTIONS", 4)

    def send(port):
        c = socket.create_connection(("127.0.0.1", port), timeout=5)
        c.sendall(b"one\ntwo\n")
        c.close()

    ready, thread = _ready_pair(send)
    lines = list(listen_lines("tcp", "127.0.0.1", 0, max_messages=2, ready_callback=ready))
    thread.join(5)

    assert lines == ["one", "two"]


def test_over_capacity_connections_are_refused_and_closed(monkeypatch):
    monkeypatch.setattr(net, "MAX_TCP_CONNECTIONS", 1)
    refused: list = []
    first_is_in = threading.Event()

    def clients(port):
        with socket.create_connection(("127.0.0.1", port), timeout=10) as first:
            first.sendall(b"<13>one\n")
            assert first_is_in.wait(10)
            with socket.create_connection(("127.0.0.1", port), timeout=10) as second:
                refused.append(second.recv(1))  # closed by the receiver
            first.sendall(b"<13>two\n")

    threads: list = []

    def ready(port):
        threads.append(threading.Thread(target=clients, args=(port,), daemon=True))
        threads[0].start()

    lines = net.listen_lines("tcp", "127.0.0.1", 0, max_messages=2, ready_callback=ready)
    assert next(lines) == "<13>one"
    first_is_in.set()
    # Sent by the first client only after the second one was refused.
    assert list(lines) == ["<13>two"]
    threads[0].join(10)
    assert refused == [b""]


# Idle reaping races the initial recv in a socket-level test, so this checks
# the listener source instead of relying on timing.

def test_idle_reap_discards_incomplete_fragment(monkeypatch):
    # The start of a record whose sender paused midway must not become a
    # truncated event when the connection is closed for being idle. When the
    # sender itself closes the connection, the rest is a complete record.
    monkeypatch.setattr(net, "TCP_IDLE_TIMEOUT", 0.3)

    def send(port):
        paused = socket.create_connection(("127.0.0.1", port), timeout=5)
        paused.sendall(b"complete\nonly the sta")
        assert paused.recv(1) == b""  # closed by the listener
        paused.close()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as closing:
            closing.sendall(b"last")

    def ready(port):
        threading.Thread(target=send, args=(port,), daemon=True).start()

    assert list(net.listen_lines("tcp", "127.0.0.1", 0, max_messages=2, ready_callback=ready)) == ["complete", "last"]
