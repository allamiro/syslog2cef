"""Send a running receiver the messages that once stopped it, and check that it goes on.

    python tests/load/hostile.py LISTEN_PORT FORWARD_PORT

The receiver listens on 127.0.0.1:LISTEN_PORT (UDP) and forwards over UDP to
FORWARD_PORT, where this script waits. After each message an ordinary one must
come through. Used on the container image in CI; needs only the standard library.
"""

import socket
import sys
import time

HOSTILE = {
    "broken character": rb'{"username":"bob\ud800","message":"m\udfff","src_ip":"192.0.2.1"}',
    "not UTF-8": b"<13>Dec 24 10:11:12 h1 app: \xff\xfe\x80",
    "large message": b"<13>Dec 24 10:11:12 h1 app: " + b"=" * 60000,
    "NUL and line breaks": b"<13>Dec 24 10:11:12 h1 app: a\x00b\rc",
    "deep JSON": b"[" * 30000,
    "long number": b'{"priority":' + b"9" * 30000 + b"}",
    "odd priority": b'{"priority":{"a":1},"message":"m"}',
    "many separators": b"<13>2026-12-24 10:11:12 host" + b"," * 60000,
    "empty": b"",
}


def main() -> int:
    listen, forward = int(sys.argv[1]), int(sys.argv[2])
    receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    receiver.bind(("127.0.0.1", forward))
    receiver.settimeout(0.5)
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sender.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)

    def comes_through(marker: str, seconds: float = 10) -> bool:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                sender.sendto(f"<13>Dec 24 10:11:12 h1 app: {marker}".encode(), ("127.0.0.1", listen))
                while True:
                    if marker.encode() in receiver.recv(65535):
                        return True
            except (socket.timeout, ConnectionError):
                continue
        return False

    if not comes_through("marker-start", 30):
        print("the receiver does not answer")
        return 1
    for number, (name, message) in enumerate(HOSTILE.items()):
        # More than once, so that a message that takes seconds is noticed too.
        for _ in range(3):
            sender.sendto(message, ("127.0.0.1", listen))
            time.sleep(0.05)
        alive = comes_through(f"marker-{number}-")
        print(f"{'ok' if alive else 'STOPPED':8}{name}")
        if not alive:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
