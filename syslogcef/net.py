"""Network input for syslogcef: receive syslog over UDP, TCP or TLS.

The listener yields raw lines exactly as the rest of the pipeline expects
them, so ``--listen`` composes with every existing option (mappings, mode
overrides, outputs).
"""

from __future__ import annotations

import errno
import ipaddress
import logging
import re
import selectors
import socket
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Callable, Iterable, Iterator, List, Optional, Tuple, Union

import time as _time

from .validation import cef_time

if TYPE_CHECKING:  # loaded only when TLS is used
    import ssl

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
# File descriptors that connections leave free, for output files that are
# reopened every hour, pattern files, and forwarding.
RESERVED_DESCRIPTORS = 24
TCP_IDLE_TIMEOUT = 300.0  # seconds without any received data
# How long new connections wait after the system refused one, for example
# because the process is out of file descriptors.
ACCEPT_PAUSE = 1.0
# Seconds between two warnings about senders that --allow-from refuses.
REFUSED_WARNING_INTERVAL = 300.0
# Seconds a client has to complete the TLS handshake.
TLS_HANDSHAKE_TIMEOUT = 30.0
# A read gives one TLS record. So many are read from one connection before the
# others have their turn: a sender of small records costs no round for each.
TLS_READS = 64

# A message that states its length in bytes, so it needs no newline (RFC 5425,
# RFC 6587). The priority must follow: other lines may start with a number.
_COUNTED_RE = re.compile(rb"([1-9][0-9]{0,6}) (?=<[0-9]{1,3}>)")

# Asked of the system for UDP, which drops what arrives while the buffer is
# full. Linux grants at most net.core.rmem_max.
UDP_RECEIVE_BUFFER = 8 * 1024 * 1024


def _max_connections() -> int:
    """MAX_TCP_CONNECTIONS, or fewer if the process may not open as many."""
    try:
        import resource

        limit = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except (ImportError, OSError, ValueError):  # not on Windows
        return MAX_TCP_CONNECTIONS
    if limit == resource.RLIM_INFINITY:
        return MAX_TCP_CONNECTIONS
    return max(1, min(MAX_TCP_CONNECTIONS, limit - RESERVED_DESCRIPTORS))


def parse_endpoint(spec: str) -> Tuple[str, str, int]:
    """Parse ``udp:514``, ``tcp:5514``, ``tls:6514``, or ``udp:10.0.0.5:514``."""

    parts = spec.split(":")
    proto = parts[0].lower()
    if proto not in ("udp", "tcp", "tls") or len(parts) not in (2, 3):
        raise ValueError(
            f"Invalid endpoint {spec!r}; expected udp:PORT, tcp:PORT, tls:PORT, or udp:HOST:PORT"
        )
    host = parts[1] if len(parts) == 3 else "0.0.0.0"
    try:
        port = int(parts[-1])
    except ValueError as exc:
        raise ValueError(f"Invalid port in endpoint {spec!r}") from exc
    if not 0 <= port <= 65535:
        raise ValueError(f"Port out of range in endpoint {spec!r}")
    return proto, host, port


def parse_networks(specs: Iterable[str]) -> List[ipaddress.IPv4Network]:
    """Parse the values of ``--allow-from``: ``192.0.2.7``, ``10.0.0.0/8``.

    One value may hold several, separated by commas.
    """

    networks = []
    for part in ",".join(specs).split(","):
        part = part.strip()
        try:
            networks.append(ipaddress.IPv4Network(part, strict=False))
        except ValueError as exc:
            raise ValueError(
                f"Invalid address {part!r}; expected an IPv4 address or network such as 10.0.0.0/8"
            ) from exc
    return networks


class _Senders:
    """Decides whose messages are read, and reports refused ones now and then."""

    def __init__(self, networks: Optional[List[ipaddress.IPv4Network]]):
        self._networks = networks
        self._refused = 0
        self._last_warning = float("-inf")

    def allowed(self, address: str) -> bool:
        if self._networks is None:
            return True
        source = ipaddress.IPv4Address(address)
        if any(source in network for network in self._networks):
            return True
        self._refused += 1
        now = _time.monotonic()
        # At most one line per interval: refused senders must not fill the log.
        if now - self._last_warning > REFUSED_WARNING_INTERVAL:
            logger.warning(
                "Refused %d message(s) or connection(s) from outside --allow-from, last from %s",
                self._refused, address,
            )
            self._refused = 0
            self._last_warning = now
        return False


def listen_lines(
    proto: str,
    host: str,
    port: int,
    *,
    max_messages: Optional[int] = None,
    ready_callback: Optional[Callable[[int], None]] = None,
    allow_from: Optional[Iterable[str]] = None,
    tls: Optional[ssl.SSLContext] = None,
) -> Iterator[str]:
    """Yield syslog lines received on the given endpoint.

    ``max_messages`` bounds the number of yielded lines (used by tests);
    ``None`` listens forever. ``ready_callback`` receives the bound port
    once the socket is listening (useful with port 0). ``allow_from`` names
    the addresses and networks that may send; ``None`` allows every sender.
    ``tls`` is required for ``proto`` "tls", see
    :func:`syslogcef.tls.server_context`.

    The port is taken by this call, not when the first line is asked for: a
    port that cannot be used raises OSError before the caller opens an output.
    """

    if (proto == "tls") != (tls is not None):
        raise ValueError("proto 'tls' and the tls settings belong together")

    senders = _Senders(None if allow_from is None else parse_networks(allow_from))
    if proto == "udp":
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, UDP_RECEIVE_BUFFER)
        except OSError:
            pass  # BSD and macOS refuse a size above their limit; keep the default
        _bind(sock, proto, host, port)
        return _listen_udp(sock, max_messages, ready_callback, senders)
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    _bind(server, proto, host, port)
    return _listen_tcp(server, proto, max_messages, ready_callback, senders, tls)


def _bind(sock: socket.socket, proto: str, host: str, port: int) -> None:
    try:
        sock.bind((host, port))
    except OSError as exc:
        sock.close()
        raise OSError(exc.errno, f"cannot listen on {proto}:{host}:{port}: {exc.strerror}") from exc


def _listen_udp(sock, max_messages, ready_callback, senders) -> Iterator[str]:
    count = 0
    try:
        if ready_callback:
            ready_callback(sock.getsockname()[1])
        logger.info("Listening on udp:%s:%s", *sock.getsockname())
        while max_messages is None or count < max_messages:
            data, addr = sock.recvfrom(MAX_DATAGRAM)
            if not senders.allowed(addr[0]):
                continue
            for raw in data.decode("utf-8", "replace").splitlines():
                if raw.strip():
                    yield raw
                    count += 1
                    if max_messages is not None and count >= max_messages:
                        return
    finally:
        sock.close()


class _Pending:
    """What a connection sent of a message that is not complete yet."""

    __slots__ = ("data", "searched", "oversized")

    def __init__(self) -> None:
        self.data = bytearray()
        # No newline stands before this place. Without it every read would
        # search the whole of a long message again.
        self.searched = 0
        # The length that a message states, if it is above the limit.
        self.oversized = 0

    def take(self, chunk: bytes) -> List[bytearray]:
        """Add what arrived; returns the messages that are complete now.

        A message ends with a newline, or states its length in front. One that
        states its length is one message, whatever it holds.
        """
        data = self.data
        data += chunk
        messages = []
        start, searched, size = 0, self.searched, len(data)
        while start < size:
            counted = _COUNTED_RE.match(data, start)
            if counted:
                end = counted.end() + int(counted.group(1))
                if end - start > MAX_TCP_BUFFER:
                    self.oversized = end - start
                    break
                if end > size:
                    break
                messages.append(data[counted.end():end])
                start = searched = end
                continue
            end = data.find(b"\n", max(start, searched))
            if end < 0:
                searched = size
                break
            messages.append(data[start:end])
            start = searched = end + 1
        if start:
            del data[:start]
        self.searched = max(searched - start, 0)
        return messages


def _split_messages(data: bytes) -> Tuple[List[bytes], bytes]:
    """The complete messages in ``data``, and what is left of it."""
    pending = _Pending()
    return [bytes(message) for message in pending.take(data)], bytes(pending.data)


class _Handshakes:
    """The TLS side of the listener: connections that are not open yet."""

    def __init__(self, context: Optional[ssl.SSLContext], selector: selectors.BaseSelector):
        self._context = context
        self._selector = selector
        self._started: dict[socket.socket, float] = {}
        self._failed = 0
        self._last_warning = float("-inf")

    def wrap(self, conn: socket.socket) -> socket.socket:
        if self._context is None:
            return conn
        # A connection that ends without the closing message of TLS is an
        # error, so that it can be told from one that the sender closed.
        secured = self._context.wrap_socket(
            conn, server_side=True, do_handshake_on_connect=False, suppress_ragged_eofs=False,
        )
        self._started[secured] = _time.monotonic()
        return secured

    def __contains__(self, sock: socket.socket) -> bool:
        return sock in self._started

    def expired(self, now: float) -> List[socket.socket]:
        return [s for s, t in self._started.items() if now - t > TLS_HANDSHAKE_TIMEOUT]

    def proceed(self, sock: socket.socket) -> None:
        """Take the next step; raises OSError if the handshake failed."""
        from ssl import SSLWantReadError, SSLWantWriteError

        try:
            sock.do_handshake()
        except SSLWantReadError:
            self._selector.modify(sock, selectors.EVENT_READ)
        except SSLWantWriteError:
            self._selector.modify(sock, selectors.EVENT_WRITE)
        else:
            self._selector.modify(sock, selectors.EVENT_READ)
            del self._started[sock]

    def forget(self, sock: socket.socket) -> None:
        self._started.pop(sock, None)

    def postpone(self, seconds: float) -> None:
        """Do not count time in which no client could get an answer."""
        for sock in self._started:
            self._started[sock] += seconds

    def failed(self, address: str, reason: object) -> None:
        """Report a failed handshake; at most one line per interval."""
        self._failed += 1
        now = _time.monotonic()
        if now - self._last_warning > REFUSED_WARNING_INTERVAL:
            logger.warning(
                "%d connection(s) without a valid TLS handshake, last from %s: %s",
                self._failed, address, reason,
            )
            self._failed = 0
            self._last_warning = now


def _unfinished(rest: bytes) -> bool:
    """True if ``rest`` starts a message that states more bytes than came."""
    return _COUNTED_RE.match(rest) is not None


def _peer(sock: socket.socket) -> str:
    try:
        return str(sock.getpeername()[0])
    except OSError:
        return "a closed connection"


def _receive(sock: socket.socket) -> Optional[bytes]:
    """What has arrived: ``b""`` once the sender closed, None if nothing yet.

    Raises OSError when the connection broke.
    """
    try:
        # At least one whole TLS record (16 KiB): select() would not see a rest
        # that is decrypted already.
        return sock.recv(65536)
    except (BlockingIOError, InterruptedError):
        return None
    except OSError as exc:
        if type(exc).__name__ in ("SSLWantReadError", "SSLWantWriteError"):
            return None
        if type(exc).__name__ == "SSLZeroReturnError":
            return b""
        raise


def _read(sock: socket.socket, secure: bool) -> Tuple[bytes, Optional[bool]]:
    """What has arrived, and how the connection ended.

    None while it is open, True if the sender closed it, False if it broke.
    Over TLS somebody on the way can cut a connection, and with it a message:
    only the sender can end it properly. Without TLS nobody can tell.
    """
    parts: List[bytes] = []
    ended = None
    for _ in range(TLS_READS if secure else 1):
        try:
            data = _receive(sock)
        except OSError:  # reset, timed out, unreachable
            ended = not secure
            break
        if data is None:
            break
        if not data:
            ended = True
            break
        parts.append(data)
    return b"".join(parts), ended


def _listen_tcp(server, proto, max_messages, ready_callback, senders, tls=None) -> Iterator[str]:
    buffers: dict[socket.socket, _Pending] = {}
    last_seen: dict[socket.socket, float] = {}
    try:
        server.listen(128)
        server.setblocking(False)
        if ready_callback:
            ready_callback(server.getsockname()[1])
        logger.info("Listening on %s:%s:%s", proto, *server.getsockname())
        sel = selectors.DefaultSelector()
        sel.register(server, selectors.EVENT_READ)
        handshakes = _Handshakes(tls, sel)
    except BaseException:
        server.close()
        raise

    def drop(sock: socket.socket) -> bytes:
        """Close a connection; returns what it sent of an unfinished message."""
        sel.unregister(sock)
        sock.close()
        last_seen.pop(sock, None)
        handshakes.forget(sock)
        pending = buffers.pop(sock, None)
        return bytes(pending.data) if pending is not None else b""

    count = 0
    # When the last round began to pass on what it read.
    selected = _time.monotonic()
    # -inf, not 0.0: within the first TCP_IDLE_TIMEOUT seconds of process
    # uptime monotonic() is small, and a 0.0 seed would suppress the very
    # first capacity warning. -inf guarantees the first refusal logs.
    last_refuse_warn = float("-inf")
    accept_after = None
    max_connections = _max_connections()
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
            if now - selected > 1:
                # The program that takes the lines was busy, for example with
                # a destination that is down. No client could get an answer
                # in that time, so it is not theirs.
                handshakes.postpone(now - selected)
            if accept_after is not None and now >= accept_after:
                sel.register(server, selectors.EVENT_READ)
                accept_after = None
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
                drop(sock)
            for sock in handshakes.expired(now):
                handshakes.failed(_peer(sock), "not completed in time")
                drop(sock)
            events = sel.select(timeout=1)
            selected = _time.monotonic()
            for key, _events in events:
                sock = key.fileobj
                if sock is server:
                    try:
                        conn, addr = server.accept()
                    except (BlockingIOError, InterruptedError, ConnectionError):
                        continue  # the client is gone already
                    except OSError as exc:
                        # Out of descriptors or memory. The connections that
                        # are open go on; the new one waits in the backlog.
                        if now - last_refuse_warn > TCP_IDLE_TIMEOUT:
                            logger.warning("Cannot accept connections for now: %s (%d open)", exc, len(buffers))
                            last_refuse_warn = now
                        sel.unregister(server)
                        accept_after = now + ACCEPT_PAUSE
                        continue
                    if not senders.allowed(addr[0]):
                        conn.close()
                        continue
                    if len(buffers) >= max_connections:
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
                    try:
                        conn = handshakes.wrap(conn)
                    except OSError:  # the client is gone already
                        conn.close()
                        continue
                    sel.register(conn, selectors.EVENT_READ)
                    buffers[conn] = _Pending()
                    last_seen[conn] = _time.monotonic()
                    logger.debug("Connection from %s", addr)
                    continue
                last_seen[sock] = _time.monotonic()
                if sock in handshakes:
                    try:
                        handshakes.proceed(sock)
                    except OSError as exc:
                        handshakes.failed(_peer(sock), getattr(exc, "reason", None) or exc)
                        drop(sock)
                        continue
                    if sock in handshakes:
                        continue
                    # Messages may have come along with the last step.
                data, ended = _read(sock, tls is not None)
                messages: List[Union[bytes, bytearray]] = []
                if data:
                    pending = buffers[sock]
                    messages.extend(pending.take(data))
                    if pending.oversized:
                        logger.warning(
                            "Dropping connection %s: a message of %d bytes is larger than %d",
                            _peer(sock), pending.oversized, MAX_TCP_BUFFER,
                        )
                        drop(sock)
                    elif len(pending.data) > MAX_TCP_BUFFER:
                        logger.warning(
                            "Dropping connection %s: %d bytes without a newline",
                            _peer(sock), len(pending.data),
                        )
                        drop(sock)
                if ended is not None and sock in buffers:
                    rest = drop(sock)
                    if ended and rest.strip() and not _unfinished(rest):
                        messages.append(rest)
                for raw in messages:
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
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


__all__ = ["listen_lines", "parse_endpoint", "parse_networks"]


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
_RECORD_TIME_RE = re.compile(rf"(?:^| )rt=([A-Za-z0-9:.+ -]{{1,40}}?){_VALUE_END}")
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
    stated = _RECORD_TIME_RE.search(extensions)
    when = (cef_time(stated.group(1)) if stated else None) or datetime.now(timezone.utc)
    host = next((found.group(1) for found in (key.search(extensions) for key in _RECORD_HOST_RES) if found), None)
    if host is None:
        host = "".join(socket.gethostname().split()) or "localhost"
    return f"<{_SYSLOG_PRI}>{_MONTHS[when.month - 1]} {when.day:2d} {when:%H:%M:%S} {host} {record}"


class SendError(ConnectionError):
    """A record could not be delivered."""


# An extension starts where a space is followed by a key; "=" is escaped in
# values.
_EXTENSION_SPLIT_RE = re.compile(r" (?=[A-Za-z0-9_.]+=)")
# Longest value, in bytes, of a record that is too large for one datagram:
# first the longest that the dictionary allows (cs1), then that of msg.
_SHORTER_VALUES = (4000, 1023, 255, 63)


def shorten_record(record: str, limit: int) -> str:
    """Cut each extension value of a CEF record to at most ``limit`` bytes."""
    header = _CEF_HEADER_RE.search(record)
    start = header.end() if header else 0
    parts = []
    for part in _EXTENSION_SPLIT_RE.split(record[start:]):
        key, equals, value = part.partition("=")
        raw = value.encode("utf-8")
        if len(raw) > limit:
            value = raw[:limit].decode("utf-8", "ignore")
            if (len(value) - len(value.rstrip("\\"))) % 2:
                value = value[:-1]  # half of an escape
        parts.append(key + equals + value)
    return record[:start] + " ".join(parts)


class SyslogSender:
    """Send CEF records to a syslog destination over UDP, TCP or TLS.

    TCP and TLS sends are newline-delimited and reconnect with backoff on failure.
    After the last of ``RETRY_DELAYS`` :class:`SendError` is raised; with
    ``keep_trying`` the sender waits for the destination instead, for input
    that never ends. A record too large for a UDP datagram is sent with its
    long values cut.
    With ``syslog_header`` each record gets a header, see
    :func:`with_syslog_header`. ``tls`` holds the settings for ``proto``
    "tls", see :func:`syslogcef.tls.client_context`.
    """

    RETRY_DELAYS = (0.5, 1.0, 2.0)
    # Between attempts with keep_trying, once RETRY_DELAYS are used up.
    WAIT_DELAY = 5.0
    # Between two warnings about the same trouble.
    WARN_INTERVAL = 60.0
    # For the destination to accept or refuse a certificate, and to read the
    # last records before the connection is closed.
    TLS_WAIT = 2.0

    def __init__(
        self, proto: str, host: str, port: int, *,
        limiter: Optional[RateLimiter] = None, syslog_header: bool = False,
        keep_trying: bool = False, tls: Optional[ssl.SSLContext] = None,
    ):
        if (proto == "tls") != (tls is not None):
            raise ValueError("proto 'tls' and the tls settings belong together")
        self.proto = proto
        self.host = host
        self.port = port
        self.limiter = limiter
        self.syslog_header = syslog_header
        self.keep_trying = keep_trying
        self._tls = tls
        self._last_cut_warning = float("-inf")
        self._sock: Optional[socket.socket] = None
        if proto == "udp":
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def _connect(self) -> socket.socket:
        sock = socket.create_connection((self.host, self.port), timeout=10)
        if self._tls is None:
            return sock
        try:
            secured = self._tls.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise
        try:
            if secured.version() == "TLSv1.3":
                self._wait_for_verdict(secured)
        except BaseException:
            secured.close()
            raise
        return secured

    def _wait_for_verdict(self, sock: socket.socket) -> None:
        # In TLS 1.3 the connection is open on this side before the
        # destination has looked at our certificate. A record sent now would
        # be lost if it refuses. What it sends next is an alert, or a session
        # ticket once it accepted; some send nothing.
        with selectors.DefaultSelector() as selector:
            selector.register(sock, selectors.EVENT_READ)
            if selector.select(self.TLS_WAIT) and self._read_nothing(sock):
                raise ConnectionError("the destination closed the connection after the TLS handshake")

    @staticmethod
    def _read_nothing(sock: socket.socket) -> bool:
        """True if the peer closed the connection; raises OSError on an alert."""
        timeout = sock.gettimeout()
        sock.settimeout(0)
        try:
            return not sock.recv(65536)
        except (BlockingIOError, InterruptedError):
            return False  # open, with nothing to read
        except OSError as exc:
            if type(exc).__name__ in ("SSLWantReadError", "SSLWantWriteError"):
                return False
            raise
        finally:
            sock.settimeout(timeout)

    def send(self, record: str) -> None:
        if self.limiter:
            self.limiter.wait()
        if self.syslog_header:
            record = with_syslog_header(record)
        attempt = 0
        while True:
            try:
                if self.proto == "udp":
                    self._send_datagram(record)
                else:
                    self._send_stream(record)
                break
            except OSError as exc:
                if attempt >= len(self.RETRY_DELAYS) and not self.keep_trying:
                    raise SendError(f"could not deliver a record to {self.host}:{self.port}: {exc}") from exc
                if attempt <= len(self.RETRY_DELAYS):
                    waiting = attempt == len(self.RETRY_DELAYS)
                    logger.warning(
                        "send to %s:%s failed (%s); %s", self.host, self.port, exc,
                        "waiting for the destination" if waiting else "trying again",
                    )
                _time.sleep(self.RETRY_DELAYS[attempt] if attempt < len(self.RETRY_DELAYS) else self.WAIT_DELAY)
                attempt += 1
        if attempt > len(self.RETRY_DELAYS):
            logger.warning("send to %s:%s works again", self.host, self.port)

    def _send_datagram(self, record: str) -> None:
        for limit in (None, *_SHORTER_VALUES):
            payload = record if limit is None else shorten_record(record, limit)
            try:
                self._sock.sendto(payload.encode("utf-8"), (self.host, self.port))
            except OSError as exc:
                if exc.errno != errno.EMSGSIZE:
                    raise
                continue
            if limit is not None:
                self._warn_cut("was sent with its values cut to %d bytes", len(record), limit)
            return
        self._warn_cut("was not sent", len(record))

    def _warn_cut(self, what: str, size: int, *args) -> None:
        now = _time.monotonic()
        level = logging.WARNING if now - self._last_cut_warning > self.WARN_INTERVAL else logging.DEBUG
        if level == logging.WARNING:
            self._last_cut_warning = now
        logger.log(level, "a record of %d characters is too large for a UDP datagram and " + what + "; use tcp:// for whole records", size, *args)

    def _send_stream(self, record: str) -> None:
        try:
            if self._sock is not None and self._closed_by_peer():
                self._disconnect()
            if self._sock is None:
                self._sock = self._connect()
            self._sock.sendall(record.encode("utf-8") + b"\n")
        except OSError:
            self._disconnect()
            raise

    def _closed_by_peer(self) -> bool:
        # The first write after the peer closed would succeed, and the record
        # be lost. Not select(), which fails for descriptors above 1023.
        return self._read_nothing(self._sock)

    def _disconnect(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def close(self) -> None:
        if self._sock is not None:
            try:
                if self._tls is not None:
                    # Says that this is the end and waits for the answer.
                    # Closing at once can discard records on their way.
                    try:
                        self._sock.settimeout(self.TLS_WAIT)
                        self._sock.unwrap()
                    except (OSError, ValueError):
                        pass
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


def create_sender(url: str, *, eps: Optional[float] = None, syslog_header: bool = False, keep_trying: bool = False, tls: Optional[ssl.SSLContext] = None):
    """Create a sender from udp://host:port, tcp://host:port, tls://host:port, or kafka://broker/topic.

    ``syslog_header`` puts a syslog header in front of each record sent to a
    udp://, tcp:// or tls:// destination. ``keep_trying`` makes these wait for
    a destination that is down instead of raising :class:`SendError`. ``tls``
    holds the settings for tls://, see :func:`syslogcef.tls.client_context`;
    without it the destination is verified in full against the authorities of
    the system.
    """

    parsed = urlparse(url)
    limiter = RateLimiter(eps) if eps is not None else None
    if parsed.scheme in ("udp", "tcp", "tls"):
        if not parsed.hostname or not parsed.port:
            raise ValueError(f"Invalid send target {url!r}; expected {parsed.scheme}://HOST:PORT")
        if parsed.scheme == "tls" and tls is None:
            from .tls import client_context

            tls = client_context()
        return SyslogSender(parsed.scheme, parsed.hostname, parsed.port, limiter=limiter, syslog_header=syslog_header, keep_trying=keep_trying, tls=tls)
    if parsed.scheme == "kafka":
        if syslog_header:
            raise ValueError("a syslog header can only be sent to udp://, tcp:// or tls://, not to kafka://")
        topic = parsed.path.lstrip("/")
        if not parsed.hostname or not topic:
            raise ValueError(f"Invalid send target {url!r}; expected kafka://BROKER:PORT/TOPIC")
        broker = f"{parsed.hostname}:{parsed.port or 9092}"
        return KafkaSender(broker, topic, limiter=limiter)
    raise ValueError(f"Unsupported send scheme {parsed.scheme!r}; use udp://, tcp://, tls://, or kafka://")


__all__ += ["RateLimiter", "SyslogSender", "KafkaSender", "SendError", "create_sender", "shorten_record", "with_syslog_header"]
