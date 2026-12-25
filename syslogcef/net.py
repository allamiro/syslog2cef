"""Network input for syslogcef: receive syslog over UDP or TCP.

The listener yields raw lines exactly as the rest of the pipeline expects
them, so ``--listen`` composes with every existing option (mappings, mode
overrides, outputs).
"""

from __future__ import annotations

import logging
import re
import selectors
import socket
from datetime import datetime, timezone
from typing import Callable, Iterator, Optional, Tuple

import time as _time

logger = logging.getLogger(__name__)

MAX_DATAGRAM = 65535

# A TCP client that streams data without ever sending a newline must not be
# able to grow its buffer without bound; connections exceeding this are
# dropped.
MAX_TCP_BUFFER = 1024 * 1024

# Aggregate limits so many well-behaved-per-connection clients cannot
# still exhaust memory or descriptors in total. New connections beyond
# the cap are refused; a connection idle past the timeout is closed.
MAX_TCP_CONNECTIONS = 512
TCP_IDLE_TIMEOUT = 300.0  # seconds without any received data


def parse_endpoint(spec: str) -> Tuple[str, str, int]:
    """Parse ``udp:514``, ``tcp:5514``, or ``udp:10.0.0.5:514``."""

    parts = spec.split(":")
    proto = parts[0].lower()
    if proto not in ("udp", "tcp") or len(parts) not in (2, 3):
        raise ValueError(
            f"Invalid endpoint {spec!r}; expected udp:PORT, tcp:PORT, or udp:HOST:PORT"
        )
    host = parts[1] if len(parts) == 3 else "0.0.0.0"
    try:
        port = int(parts[-1])
    except ValueError as exc:
        raise ValueError(f"Invalid port in endpoint {spec!r}") from exc
    if not 0 <= port <= 65535:
        raise ValueError(f"Port out of range in endpoint {spec!r}")
    return proto, host, port


def listen_lines(
    proto: str,
    host: str,
    port: int,
    *,
    max_messages: Optional[int] = None,
    ready_callback: Optional[Callable[[int], None]] = None,
) -> Iterator[str]:
    """Yield syslog lines received on the given endpoint.

    ``max_messages`` bounds the number of yielded lines (used by tests);
    ``None`` listens forever. ``ready_callback`` receives the bound port
    once the socket is listening (useful with port 0).
    """

    if proto == "udp":
        yield from _listen_udp(host, port, max_messages, ready_callback)
    else:
        yield from _listen_tcp(host, port, max_messages, ready_callback)


def _listen_udp(host, port, max_messages, ready_callback) -> Iterator[str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    if ready_callback:
        ready_callback(sock.getsockname()[1])
    logger.info("Listening on udp:%s:%s", *sock.getsockname())
    count = 0
    try:
        while max_messages is None or count < max_messages:
            data, _addr = sock.recvfrom(MAX_DATAGRAM)
            for raw in data.decode("utf-8", "replace").splitlines():
                if raw.strip():
                    yield raw
                    count += 1
                    if max_messages is not None and count >= max_messages:
                        return
    finally:
        sock.close()


def _listen_tcp(host, port, max_messages, ready_callback) -> Iterator[str]:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(16)
    server.setblocking(False)
    if ready_callback:
        ready_callback(server.getsockname()[1])
    logger.info("Listening on tcp:%s:%s", *server.getsockname())

    sel = selectors.DefaultSelector()
    sel.register(server, selectors.EVENT_READ)
    buffers: dict[socket.socket, bytes] = {}
    last_seen: dict[socket.socket, float] = {}
    count = 0
    # -inf, not 0.0: within the first TCP_IDLE_TIMEOUT seconds of process
    # uptime monotonic() is small, and a 0.0 seed would suppress the very
    # first capacity warning. -inf guarantees the first refusal logs.
    last_refuse_warn = float("-inf")
    try:
        while max_messages is None or count < max_messages:
            # Reap idle connections between selects so a client that
            # connects and goes silent cannot hold a slot forever.
            # Tradeoff: a client totally silent for the full timeout that
            # then resumes without reading may lose its first post-reap
            # write (its sendall can succeed locally before a later write
            # sees EPIPE). This is inherent to reaping and acceptable —
            # syslog delivery is best-effort and TCP clients reconnect.
            now = _time.monotonic()
            idle = [s for s, t in last_seen.items() if now - t > TCP_IDLE_TIMEOUT]
            if idle:
                # last_seen cannot advance while our consumer is busy with
                # a yielded line, so a client that sent records during a
                # long stall only looks idle. Spare sockets with input
                # waiting; the select below reads them.
                readable = {key.fileobj for key, _events in sel.select(timeout=0)}
                idle = [s for s in idle if s not in readable]
            for sock in idle:
                logger.info("Closing idle connection after %.0fs", TCP_IDLE_TIMEOUT)
                # Discard any buffered remainder: the receive loop already
                # emitted every newline-terminated record, so whatever is
                # left is an incomplete fragment of a record the (still
                # connected) client paused midway through. Unlike the EOF
                # path — where a client close signals the record is done —
                # emitting a reap fragment would produce a truncated event.
                sel.unregister(sock)
                sock.close()
                buffers.pop(sock, None)
                last_seen.pop(sock, None)
            for key, _events in sel.select(timeout=1):
                sock = key.fileobj
                if sock is server:
                    conn, addr = server.accept()
                    if len(buffers) >= MAX_TCP_CONNECTIONS:
                        # At capacity: refuse rather than let aggregate
                        # buffers/descriptors grow without bound. Warn at
                        # most once per idle-timeout window so a flood of
                        # reconnects cannot itself become a log-DoS.
                        if now - last_refuse_warn > TCP_IDLE_TIMEOUT:
                            logger.warning(
                                "Refusing connections: at capacity (%d open)",
                                len(buffers),
                            )
                            last_refuse_warn = now
                        conn.close()
                        continue
                    conn.setblocking(False)
                    sel.register(conn, selectors.EVENT_READ)
                    buffers[conn] = b""
                    last_seen[conn] = _time.monotonic()
                    logger.debug("Connection from %s", addr)
                    continue
                last_seen[sock] = _time.monotonic()
                try:
                    data = sock.recv(65536)
                except (BlockingIOError, InterruptedError):
                    continue
                except ConnectionError:
                    data = b""
                if not data:
                    sel.unregister(sock)
                    sock.close()
                    remainder = buffers.pop(sock, b"")
                    last_seen.pop(sock, None)
                    line = remainder.decode("utf-8", "replace").strip()
                    if line:
                        yield line
                        count += 1
                    continue
                buffers[sock] += data
                if len(buffers[sock]) > MAX_TCP_BUFFER and b"\n" not in buffers[sock]:
                    peer = None
                    try:
                        peer = sock.getpeername()
                    except OSError:
                        pass
                    logger.warning(
                        "Dropping connection %s: %d bytes without a newline",
                        peer, len(buffers[sock]),
                    )
                    sel.unregister(sock)
                    sock.close()
                    buffers.pop(sock, None)
                    last_seen.pop(sock, None)
                    continue
                while b"\n" in buffers[sock]:
                    raw, buffers[sock] = buffers[sock].split(b"\n", 1)
                    line = raw.decode("utf-8", "replace").rstrip("\r")
                    if line.strip():
                        yield line
                        count += 1
                        if max_messages is not None and count >= max_messages:
                            return
    finally:
        for sock in list(buffers):
            sock.close()
        last_seen.clear()
        sel.close()
        server.close()


__all__ = ["listen_lines", "parse_endpoint"]


# --------------------------------------------------------------------------
# Network output: forward CEF records to a SIEM or pipeline.

from urllib.parse import urlparse


class RateLimiter:
    """Simple events-per-second pacer."""

    def __init__(self, eps: float, clock=_time.monotonic, sleep=_time.sleep):
        if eps <= 0:
            raise ValueError("eps must be positive")
        self.interval = 1.0 / eps
        self._clock = clock
        self._sleep = sleep
        self._next = self._clock()

    def wait(self) -> None:
        now = self._clock()
        if now < self._next:
            self._sleep(self._next - now)
            now = self._clock()
        # Schedule the next slot one full interval after the later of the
        # previous slot and now, so falling behind never permits
        # back-to-back sends that exceed the configured rate.
        self._next = max(self._next, now) + self.interval


# A record up to its extensions. A pipe in a header value is escaped.
_CEF_HEADER_RE = re.compile(r"CEF:\d+(?:\|(?:[^|\\]|\\.)*){6}\|")
# "=" is escaped in every value, so these match real keys only. A value may
# hold spaces and ends where the next key starts.
_VALUE_END = r"(?= [A-Za-z0-9_.]+=|$)"
_RECORD_TIME_RE = re.compile(rf"(?:^| )rt=([0-9]{{13}}){_VALUE_END}")
_RECORD_HOST_RES = tuple(
    re.compile(rf"(?:^| ){key}=([A-Za-z0-9._:-]{{1,255}}){_VALUE_END}") for key in ("dvchost", "shost")
)
# Not strftime("%b"), which follows the locale.
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
# Facility local0, severity informational. The severity of the event is in
# the CEF header.
_SYSLOG_PRI = 134


def with_syslog_header(record: str) -> str:
    """Put a BSD syslog header (RFC 3164) in front of a CEF record.

    Time and host are those of the record (``rt``; ``dvchost`` or ``shost``),
    so the receiver sees the device and not this machine. A record without
    them gets the current time and the name of this machine. The time is
    in UTC, which is how the parsers read such a header.
    """
    header = _CEF_HEADER_RE.match(record)
    extensions = record[header.end():] if header else ""
    when = datetime.now(timezone.utc)
    stated = _RECORD_TIME_RE.search(extensions)
    if stated:
        try:
            when = datetime.fromtimestamp(int(stated.group(1)) / 1000, timezone.utc)
        except (ValueError, OverflowError, OSError):
            pass
    host = next((found.group(1) for found in (key.search(extensions) for key in _RECORD_HOST_RES) if found), None)
    if host is None:
        host = "".join(socket.gethostname().split()) or "localhost"
    return f"<{_SYSLOG_PRI}>{_MONTHS[when.month - 1]} {when.day:2d} {when:%H:%M:%S} {host} {record}"


class SyslogSender:
    """Send CEF records to a syslog destination over UDP or TCP.

    TCP sends are newline-delimited and reconnect with backoff on failure.
    With ``syslog_header`` each record gets a header, see
    :func:`with_syslog_header`.
    """

    RETRY_DELAYS = (0.5, 1.0, 2.0)

    def __init__(
        self, proto: str, host: str, port: int, *,
        limiter: Optional[RateLimiter] = None, syslog_header: bool = False,
    ):
        self.proto = proto
        self.host = host
        self.port = port
        self.limiter = limiter
        self.syslog_header = syslog_header
        self._sock: Optional[socket.socket] = None
        if proto == "udp":
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def _connect(self) -> socket.socket:
        sock = socket.create_connection((self.host, self.port), timeout=10)
        return sock

    def send(self, record: str) -> None:
        if self.limiter:
            self.limiter.wait()
        if self.syslog_header:
            record = with_syslog_header(record)
        payload = record.encode("utf-8")
        if self.proto == "udp":
            self._sock.sendto(payload, (self.host, self.port))
            return
        data = payload + b"\n"
        last_error: Optional[Exception] = None
        for attempt, delay in enumerate((0.0,) + self.RETRY_DELAYS):
            if delay:
                _time.sleep(delay)
            try:
                if self._sock is None:
                    self._sock = self._connect()
                self._sock.sendall(data)
                return
            except OSError as exc:
                last_error = exc
                logger.warning("send to %s:%s failed (%s); reconnecting", self.host, self.port, exc)
                if self._sock is not None:
                    try:
                        self._sock.close()
                    except OSError:
                        pass
                    self._sock = None
        raise ConnectionError(f"Could not deliver record to {self.host}:{self.port}") from last_error

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None


class KafkaSender:
    """Send CEF records to a Kafka topic (requires the 'kafka' extra)."""

    def __init__(self, broker: str, topic: str, *, limiter: Optional[RateLimiter] = None, producer=None):
        self.topic = topic
        self.limiter = limiter
        self._async_error: Optional[Exception] = None
        if producer is None:
            try:
                from kafka import KafkaProducer
            except ImportError as exc:
                raise RuntimeError(
                    "Kafka output requires the kafka extra: pip install syslog2cef[kafka]"
                ) from exc
            producer = KafkaProducer(bootstrap_servers=broker)
        self.producer = producer

    def _record_error(self, exc: Exception) -> None:
        logger.error("Kafka delivery failed: %s", exc)
        self._async_error = exc

    def send(self, record: str) -> None:
        if self._async_error is not None:
            raise ConnectionError(
                f"Kafka delivery previously failed: {self._async_error}"
            )
        if self.limiter:
            self.limiter.wait()
        future = self.producer.send(self.topic, record.encode("utf-8"))
        add_errback = getattr(future, "add_errback", None)
        if add_errback:
            add_errback(self._record_error)

    def close(self) -> None:
        try:
            self.producer.flush()
        finally:
            close = getattr(self.producer, "close", None)
            if close:
                close()
        if self._async_error is not None:
            raise ConnectionError(
                f"Kafka delivery failed: {self._async_error}"
            )


def create_sender(url: str, *, eps: Optional[float] = None, syslog_header: bool = False):
    """Create a sender from udp://host:port, tcp://host:port, or kafka://broker/topic.

    ``syslog_header`` puts a syslog header in front of each record sent to a
    udp:// or tcp:// destination.
    """

    parsed = urlparse(url)
    limiter = RateLimiter(eps) if eps is not None else None
    if parsed.scheme in ("udp", "tcp"):
        if not parsed.hostname or not parsed.port:
            raise ValueError(f"Invalid send target {url!r}; expected {parsed.scheme}://HOST:PORT")
        return SyslogSender(parsed.scheme, parsed.hostname, parsed.port, limiter=limiter, syslog_header=syslog_header)
    if parsed.scheme == "kafka":
        if syslog_header:
            raise ValueError("a syslog header can only be sent to udp:// or tcp://, not to kafka://")
        topic = parsed.path.lstrip("/")
        if not parsed.hostname or not topic:
            raise ValueError(f"Invalid send target {url!r}; expected kafka://BROKER:PORT/TOPIC")
        broker = f"{parsed.hostname}:{parsed.port or 9092}"
        return KafkaSender(broker, topic, limiter=limiter)
    raise ValueError(f"Unsupported send scheme {parsed.scheme!r}; use udp://, tcp://, or kafka://")


__all__ += ["RateLimiter", "SyslogSender", "KafkaSender", "create_sender", "with_syslog_header"]
