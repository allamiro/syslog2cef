#!/usr/bin/env python3
"""Measure how much syslog2cef handles on this machine, and that nothing is lost.

    python tests/load/capacity.py                 # everything, about a minute
    python tests/load/capacity.py tail udp        # only these
    python tests/load/capacity.py --lines 200000 files

Every line carries the name of its stream and a number, so a record that is
lost, sent twice, out of order or in the wrong output is found. The exit
status is 1 if any is. UDP may lose lines by design; its result is a share.
Results are printed per wall clock second: run it on a quiet machine.
"""

import argparse
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

LINES = (
    "<166>Jan  6 11:07:53 fw1 %ASA-6-302013: Built outbound TCP connection 1 for outside:203.0.113.7/443 "
    "(203.0.113.7/443) to inside:10.0.0.5/51000 (10.0.0.5/51000) id-{}-{}-end",
    "<86>Jan  6 11:07:53 srv1 sshd[12]: Failed password for root from 198.51.100.7 port 40022 ssh2 id-{}-{}-end",
    '<189>date=2026-01-06 time=11:07:53 devname="FG1" devid="FG100E" logid="0000000013" type="traffic" '
    'level="notice" srcip=10.1.1.5 srcport=51000 dstip=203.0.113.9 dstport=443 action="accept" note="id-{}-{}-end"',
    "<13>1 2026-01-06T11:07:53Z web1 nginx 77 - - GET /index.html 200 id-{}-{}-end",
)
ID_RE = re.compile(r"id-(\w+)-(\d+)-end")
DEADLINE = 60.0
failed = False


def line(stream, number):
    return LINES[number % len(LINES)].format(stream, number) + "\n"


def lines(stream, count, start=0):
    return "".join(line(stream, number) for number in range(start, start + count))


def numbers(output):
    """The numbers found in each stream of an output file, in order."""
    found = {}
    with open(output, encoding="utf-8") as records:
        for record in records:
            stream, number = ID_RE.search(record).groups()
            found.setdefault(stream, []).append(int(number))
    return found


def expected(streams, count):
    return {f"s{stream}": list(range(count)) for stream in range(streams)}


def run(*args):
    return subprocess.Popen([sys.executable, "-m", "syslogcef", *map(str, args)])


def stop(process):
    process.send_signal(signal.SIGINT)
    process.wait(timeout=30)


def report(what, count, seconds, complete):
    global failed
    failed = failed or not complete
    print(f"{what}: {count / seconds:,.0f} lines/s, {'nothing lost' if complete else 'RECORDS LOST OR MIXED UP'}", flush=True)


def wait_for_lines(output, count):
    deadline = time.monotonic() + DEADLINE
    while time.monotonic() < deadline:
        with open(output, "rb") as records:
            if sum(1 for _ in records) >= count:
                return
        time.sleep(0.2)


def free_port(kind):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def files(folder, count):
    """One file, converted by one process and by a pool of four."""
    source, output = folder / "one.log", folder / "one.cef"
    source.write_text(lines("s0", count), encoding="utf-8")
    for name, options in (("one process", ()), ("--multiprocess --pool-size 4", ("--multiprocess", "--pool-size", 4))):
        start = time.monotonic()
        run(source, "-o", output, *options).wait()
        report(f"one file, {name}", count, time.monotonic() - start, numbers(output) == expected(1, count))


def pipelines(folder, count):
    """Four inputs to four outputs at the same time, a process for each."""
    for stream in range(4):
        (folder / f"{stream}.log").write_text(lines(f"s{stream}", count), encoding="utf-8")
    start = time.monotonic()
    processes = [run(folder / f"{stream}.log", "-o", folder / f"{stream}.cef") for stream in range(4)]
    for process in processes:
        process.wait()
    seconds = time.monotonic() - start
    complete = all(numbers(folder / f"{stream}.cef") == {f"s{stream}": list(range(count))} for stream in range(4))
    report("four files to four outputs at once", 4 * count, seconds, complete)


def tail(folder, count):
    """A hundred files that grow at the same time, to one output."""
    streams, each = 100, count // 100
    sources = [folder / f"tail{stream}.log" for stream in range(streams)]
    for source in sources:
        source.touch()
    output = folder / "tail.cef"
    process = run("--tail", *sources, "-o", output)
    time.sleep(1.5)
    start = time.monotonic()
    for part in range(4):
        for stream, source in enumerate(sources):
            with source.open("a", encoding="utf-8") as log:
                log.write(lines(f"s{stream}", each // 4, part * (each // 4)))
    total = streams * (each // 4) * 4
    wait_for_lines(output, total)
    seconds = time.monotonic() - start
    stop(process)
    report("100 growing files to one output", total, seconds, numbers(output) == expected(streams, each // 4 * 4))


def tcp(folder, count):
    """Two hundred TCP senders, forwarded to a TCP destination and a file."""
    streams, each = 200, count // 200
    output, delivered = folder / "tcp.cef", folder / "delivered.cef"
    port = free_port(socket.SOCK_STREAM)
    with socket.socket() as destination, delivered.open("wb") as received:
        destination.bind(("127.0.0.1", 0))
        destination.listen()

        def receive():
            conn, _address = destination.accept()
            while True:
                data = conn.recv(65536)
                if not data:
                    return
                received.write(data)
                received.flush()

        receiver = threading.Thread(target=receive, daemon=True)
        receiver.start()
        process = run("--listen", f"tcp:127.0.0.1:{port}", "-o", output, "--send", f"tcp://127.0.0.1:{destination.getsockname()[1]}")
        time.sleep(1.5)
        start = time.monotonic()
        clients = [socket.create_connection(("127.0.0.1", port)) for _ in range(streams)]
        senders = [
            threading.Thread(target=client.sendall, args=(lines(f"s{stream}", each).encode(),))
            for stream, client in enumerate(clients)
        ]
        for sender in senders:
            sender.start()
        for sender in senders:
            sender.join()
        wait_for_lines(delivered, streams * each)
        seconds = time.monotonic() - start
        stop(process)
        receiver.join(10)
        for client in clients:
            client.close()
    complete = numbers(output) == numbers(delivered) == expected(streams, each)
    report("200 TCP senders to a file and a TCP destination", streams * each, seconds, complete)


def udp(folder, _count):
    """UDP at rising rates for three seconds each."""
    output = folder / "udp.cef"
    for options in ((), ("--multiprocess", "--pool-size", 4)):
        for rate in (2000, 5000, 10000, 20000):
            port, total = free_port(socket.SOCK_DGRAM), rate * 3
            process = run("--listen", f"udp:127.0.0.1:{port}", "-o", output, *options)
            time.sleep(1.5)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                start = time.monotonic()
                for number in range(total):
                    if number % 50 == 0:
                        time.sleep(max(0.0, start + number / rate - time.monotonic()))
                    sender.sendto(line("s0", number).encode(), ("127.0.0.1", port))
                sent = total / (time.monotonic() - start)
            size = -1
            while size != output.stat().st_size:
                size = output.stat().st_size
                time.sleep(0.5)
            stop(process)
            share = len(numbers(output).get("s0", ())) / total
            print(f"UDP {' '.join(map(str, options)) or 'one process'}, {sent:,.0f} lines/s sent: {share:.1%} received", flush=True)


CHECKS = {check.__name__: check for check in (files, pipelines, tail, tcp, udp)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("checks", nargs="*", metavar="CHECK", help=f"any of: {', '.join(CHECKS)} (default: all)")
    parser.add_argument("--lines", type=int, default=40000, help="lines per check (default: 40000)")
    args = parser.parse_args()
    unknown = set(args.checks) - set(CHECKS)
    if unknown:
        parser.error(f"unknown check: {', '.join(sorted(unknown))}")
    if args.lines < 1000:
        parser.error("--lines must be at least 1000")
    with tempfile.TemporaryDirectory() as folder:
        for name in args.checks or CHECKS:
            CHECKS[name](Path(folder), args.lines)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
