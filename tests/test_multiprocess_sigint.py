"""--multiprocess input handling: Ctrl-C on never-ending input, order, errors.

The process pool must not be left waiting on an input that never ends:
SIGINT exits with status 130, without a traceback, and takes every
worker process with it.
"""

from __future__ import annotations

import os
import queue
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

needs_sigint = pytest.mark.skipif(sys.platform == "win32", reason="needs SIGINT and process groups")

REPO_ROOT = Path(__file__).resolve().parent.parent
RFC3164 = "<34>Oct 11 22:14:15 mymachine su[123]: user=alice action=login"

# Seconds the CLI may take to exit after SIGINT before the test calls it hung.
EXIT_TIMEOUT = 10


def _children(pid: int) -> list | None:
    """Direct children of *pid*, or None when they cannot be listed."""
    try:
        import psutil  # type: ignore[import-not-found]
    except ImportError:
        psutil = None
    if psutil is not None:
        try:
            return [child.pid for child in psutil.Process(pid).children()]
        except psutil.NoSuchProcess:
            return []
    pgrep = shutil.which("pgrep")
    if pgrep is None:
        return None
    result = subprocess.run([pgrep, "-P", str(pid)], capture_output=True, text=True)
    if result.returncode not in (0, 1):  # 1 means no match
        return None
    return [int(token) for token in result.stdout.split()]


def _descendants(pid: int) -> list | None:
    """All descendants of *pid* (pool workers may sit under a forkserver)."""
    found = []
    pending = [pid]
    while pending:
        children = _children(pending.pop())
        if children is None:
            return None
        found.extend(children)
        pending.extend(children)
    return found


def _is_zombie(pid: int) -> bool:
    """True for a process that has exited but was not reaped yet.

    In a container whose PID 1 does not reap orphans, an exited
    multiprocessing helper stays a zombie (state Z) forever and still
    answers os.kill(pid, 0); it is not a running worker.
    """
    try:
        import psutil
    except ImportError:
        psutil = None
    if psutil is not None:
        try:
            return psutil.Process(pid).status() == psutil.STATUS_ZOMBIE
        except psutil.NoSuchProcess:
            return False
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as stat:
            # Field 3, after the parenthesized command name (which may
            # itself contain spaces or parentheses).
            return stat.read().rsplit(")", 1)[1].split()[0] == "Z"
    except (OSError, IndexError):
        pass
    ps = shutil.which("ps")
    if ps is not None:
        result = subprocess.run([ps, "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
        return result.stdout.strip().startswith("Z")
    return False


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return not _is_zombie(pid)


class _Cli:
    """The CLI in its own process group, with its pipes drained by threads.

    Reader threads feed a queue instead of select() on the buffered text
    pipe, which can miss lines already pulled into the buffer.
    """

    def __init__(self, argv):
        # An ignored SIGINT is inherited across exec: the CLI would never
        # see the Ctrl-C and the test would report a false hang.
        assert signal.getsignal(signal.SIGINT) is not signal.SIG_IGN, "SIGINT is ignored in the test process"
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "syslogcef", *argv],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=REPO_ROOT,
            start_new_session=True,
        )
        self.lines: queue.Queue = queue.Queue()
        self.err: list = []
        self._threads = [
            threading.Thread(target=self._pump, args=(self.proc.stdout, self.lines.put), daemon=True),
            threading.Thread(target=self._pump, args=(self.proc.stderr, self.err.append), daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    @staticmethod
    def _pump(pipe, sink):
        for line in pipe:
            sink(line)
        sink(None)

    def wait_for_output(self, feed, timeout: float = 30) -> str:
        """Call *feed* until the first stdout line arrives; return it."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            feed()
            try:
                line = self.lines.get(timeout=0.2)
            except queue.Empty:
                continue
            assert line is not None, "syslogcef exited early: " + "".join(filter(None, self.err))
            return line
        pytest.fail("no output from syslogcef")

    def wait_until_quiet(self, quiet: float = 1.5, timeout: float = 30) -> None:
        """Read stdout until no line arrives for *quiet* seconds.

        Every line fed so far has then been converted and the input is
        idle, blocked waiting for more: the state Ctrl-C must handle.
        """
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                line = self.lines.get(timeout=quiet)
            except queue.Empty:
                return
            assert line is not None, "syslogcef exited early: " + "".join(filter(None, self.err))
        pytest.fail("syslogcef output never went quiet")

    def interrupt(self):
        """Ctrl-C as a terminal sends it: SIGINT to the whole process group."""
        os.killpg(self.proc.pid, signal.SIGINT)
        try:
            status = self.proc.wait(timeout=EXIT_TIMEOUT)
        except subprocess.TimeoutExpired:
            pytest.fail(f"syslogcef did not exit within {EXIT_TIMEOUT}s of SIGINT")
        for thread in self._threads:
            thread.join(timeout=5)
        return status, "".join(filter(None, self.err))

    def kill(self):
        if self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                # macOS reports EPERM for a group left with only zombies.
                pass
            self.proc.wait()
        for pipe in (self.proc.stdout, self.proc.stderr):
            pipe.close()


def _assert_interrupted_cleanly(cli: _Cli, feed):
    assert cli.wait_for_output(feed).startswith("CEF:0|")
    cli.wait_until_quiet()
    workers = _descendants(cli.proc.pid)
    status, err = cli.interrupt()

    assert status == 130, err
    assert "Traceback" not in err
    assert "KeyboardInterrupt" not in err
    if workers is None:
        return  # no psutil or pgrep: cannot look for orphans
    assert workers, "expected pool worker processes"
    # Orphans would be reparented and keep running; give init a moment to
    # reap workers that exited along with the parent.
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline and any(_alive(pid) for pid in workers):
        time.sleep(0.1)
    assert not [pid for pid in workers if _alive(pid)], "worker processes left running"


@needs_sigint
def test_tail_multiprocess_interrupt_exits_130(tmp_path: Path):
    log = tmp_path / "in.log"
    log.write_text("", encoding="utf-8")

    def feed():
        with log.open("a", encoding="utf-8") as fp:
            fp.write(RFC3164 + "\n")

    cli = _Cli(["--tail", "--multiprocess", "--pool-size", "2", str(log)])
    try:
        _assert_interrupted_cleanly(cli, feed)
    finally:
        cli.kill()


@needs_sigint
def test_listen_multiprocess_interrupt_exits_130():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def feed():
        sender.sendto(RFC3164.encode("utf-8"), ("127.0.0.1", port))

    cli = _Cli(["--listen", f"udp:127.0.0.1:{port}", "--multiprocess", "--pool-size", "2"])
    try:
        _assert_interrupted_cleanly(cli, feed)
    finally:
        cli.kill()
        sender.close()


def test_multiprocess_keeps_input_order_across_chunks():
    from syslogcef.cli import process_lines

    # Several pool tasks' worth of distinct lines, so out-of-order results
    # would show.
    lines = [f"<34>Oct 11 22:14:15 host{i} su[{i}]: user=u{i} action=login" for i in range(2000)]
    kwargs = dict(mode=None, mapping=None, pool_size=2)

    expected = list(process_lines(lines, use_multiprocessing=False, **kwargs))
    assert list(process_lines(lines, use_multiprocessing=True, **kwargs)) == expected


def test_multiprocess_input_error_after_earlier_records():
    from syslogcef.cli import process_lines

    def lines():
        yield RFC3164
        yield RFC3164
        raise OSError("input failed")

    out = []
    with pytest.raises(OSError, match="input failed"):
        for cef in process_lines(lines(), mode=None, mapping=None, use_multiprocessing=True, pool_size=1):
            out.append(cef)
    assert len(out) == 2
    assert all(cef.startswith("CEF:0|") for cef in out)


def test_multiprocess_strict_failure_after_earlier_records():
    from syslogcef.cli import process_lines
    from syslogcef.validation import CEFValidationError

    good = "<166>Jan  1 12:34:56 fw1 asa[1]: %ASA-6-302013: Built inbound src=10.0.0.1 dst=10.0.0.2"
    bad = "<166>Jan  1 12:34:56 fw1 asa[1]: %ASA-6-302013: x src=notanip"
    # One pool task: the records before the failing line still come out,
    # in order, as they did when every line was its own task.
    lines = [good] * 5 + [bad] + [good] * 3

    out = []
    with pytest.raises(CEFValidationError):
        for cef in process_lines(lines, mode=None, mapping=None, use_multiprocessing=True, pool_size=1, validate=True, strict=True):
            out.append(cef)
    assert len(out) == 5


def test_multiprocess_input_that_cannot_be_iterated_raises(tmp_path: Path):
    # Review on #143: iter() failing in the reader thread (a closed file)
    # must reach the caller, not leave it waiting forever.
    from syslogcef.cli import process_lines

    handle = (tmp_path / "in.log").open("w+", encoding="utf-8")
    handle.close()
    outcome: dict = {}

    def run() -> None:
        try:
            list(process_lines(handle, mode=None, mapping=None, use_multiprocessing=True, pool_size=1))
        except Exception as exc:  # recorded for the assertion below
            outcome["error"] = exc

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(30)
    assert not worker.is_alive(), "process_lines hung on an input that cannot be iterated"
    assert isinstance(outcome.get("error"), ValueError)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no POSIX zombie processes")
def test_exited_but_unreaped_child_does_not_count_as_alive():
    # Review on #143: where PID 1 does not reap orphans, an exited helper
    # stays a zombie that still answers os.kill(pid, 0).
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    pid = child.pid
    try:
        deadline = time.monotonic() + 10
        while not _is_zombie(pid):
            assert time.monotonic() < deadline, "child did not exit"
            time.sleep(0.05)
        os.kill(pid, 0)  # still in the process table
        assert not _alive(pid)
    finally:
        child.wait()


def test_long_lines_do_not_pile_up_in_memory():
    import queue

    from syslogcef import cli

    feed = cli._LineQueue(1000, 100)
    feed.put_nowait("x" * 60)
    feed.put_nowait("y" * 60)
    with pytest.raises(queue.Full):
        feed.put_nowait("z")
    assert feed.get_nowait() == "x" * 60
    feed.put_nowait("z")
    feed.put_nowait(cli._INPUT_END)
    assert [feed.get_nowait() for _ in range(3)] == ["y" * 60, "z", cli._INPUT_END]
    with pytest.raises(queue.Empty):
        feed.get_nowait()


def test_a_chunk_of_long_lines_is_short(monkeypatch):
    from syslogcef import cli

    monkeypatch.setattr(cli, "_MP_CHUNK_CHARS", 100)
    feed = cli._LineQueue(1000, 10**6)
    for size in (60, 60, 60, 500, 1):
        feed.put_nowait("x" * size)
    feed.put_nowait(cli._INPUT_END)
    sizes = []
    end = None
    while end is None:
        chunk, end = cli._take_chunk(feed, block=False)
        sizes.append([len(line) for line in chunk])
    assert sizes == [[60, 60], [60, 500], [1]]


def test_interrupt_inside_a_lock_exits_130(monkeypatch):
    from syslogcef import cli

    def interrupted(argv):
        lock = threading.Lock()
        with lock:
            lock.release()  # as when Ctrl-C arrives while a Condition takes its lock back
            raise KeyboardInterrupt

    monkeypatch.setattr(cli, "_main", interrupted)
    assert cli.main([]) == 130


def test_other_runtime_errors_are_not_taken_for_an_interrupt(monkeypatch):
    from syslogcef import cli

    def broken(argv):
        raise RuntimeError("a bug")

    monkeypatch.setattr(cli, "_main", broken)
    with pytest.raises(RuntimeError, match="a bug"):
        cli.main([])
