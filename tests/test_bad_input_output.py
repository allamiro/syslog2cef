"""Damaged text, unusable files and ports: one line of explanation, no traceback."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from syslogcef import convert_line
from syslogcef.cli import main

ROOT = Path(__file__).resolve().parent.parent
LINE = "<13>Jan  6 11:07:53 host app: "
HALF = "\ud800"


def run(*args, stdin=b"", **env):
    return subprocess.run(
        [sys.executable, "-m", "syslogcef", *map(str, args)], input=stdin, capture_output=True, timeout=60,
        cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT), **env},
    )


@pytest.mark.parametrize("record", [
    {"message": "two", "username": "bob" + HALF, "client_ip": "192.0.2.1"},
    {"@timestamp": "2026-01-06T11:07:53Z", "host": "h" + HALF, "programname": "a" + HALF, "message": "m" + HALF},
    {"eventSource": "s3", "sourceIPAddress": "192.0.2.1", "userName": "u" + HALF, HALF: HALF},
])
@pytest.mark.parametrize("header", ["", LINE])
def test_half_a_character_in_json_can_be_written(record, header):
    line = header + json.dumps(record)
    assert "\\ud800" in line
    assert HALF not in convert_line(line)
    convert_line(line).encode("utf-8")


def test_whole_characters_are_kept():
    line = LINE + json.dumps({"username": "\u0633\U0001f600"})
    assert "duser=\u0633\U0001f600" in convert_line(line)


@pytest.mark.parametrize("options", [[], ["--explain"], ["--stats"], ["--multiprocess", "--pool-size", "2"]])
def test_half_a_character_does_not_end_the_run(tmp_path, options):
    log = tmp_path / "in.log"
    log.write_text(json.dumps({"message": "m", "username": "bob" + HALF, "host": HALF}) + "\n" + LINE + "after\n")
    result = run(*options, log)
    assert result.returncode == 0, result.stderr
    assert b"msg=after" in result.stdout
    result.stdout.decode("utf-8")


@pytest.mark.parametrize("encoding", ["utf-8", "ascii", "latin-1"])
def test_stdin_and_stdout_take_any_byte(encoding):
    text = LINE.encode() + b"caf\xe9 \xe2\x82\xac\n" + LINE.encode() + b"after\n"
    result = run(stdin=text, PYTHONIOENCODING=encoding)
    assert result.returncode == 0, result.stderr
    assert "msg=caf\ufffd \u20ac " in result.stdout.decode("utf-8")
    assert b"msg=after" in result.stdout


def _bad_inputs(tmp_path):
    unreadable = tmp_path / "secret.log"
    unreadable.write_text("x")
    unreadable.chmod(0)
    inputs = [(tmp_path / "missing.log", "No such file"), (tmp_path, "directory")]
    if not os.access(unreadable, os.R_OK):  # root reads everything
        inputs.append((unreadable, "Permission denied"))
    return inputs


@pytest.mark.parametrize("tail", [[], ["--tail"]])
def test_an_unusable_input_is_explained_and_leaves_the_output_alone(tmp_path, capsys, tail):
    good, archive = tmp_path / "good.log", tmp_path / "archive.cef"
    good.write_text(LINE + "x\n")
    archive.write_text("kept\n")
    for path, reason in _bad_inputs(tmp_path):
        assert main([*tail, str(good), str(path), "--output", str(archive)]) == 1
        error = capsys.readouterr().err
        assert error.startswith(f"syslogcef: {path}: ") and reason in error and error.count("\n") == 1
        assert archive.read_text() == "kept\n"


def test_a_pipe_can_be_an_input(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("no named pipes")
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    process = subprocess.Popen([sys.executable, "-m", "syslogcef", str(pipe)], stdout=subprocess.PIPE, cwd=ROOT)
    pipe.write_text(LINE + "through a pipe\n")
    assert b"msg=through a pipe" in process.communicate(timeout=60)[0]


def test_an_unusable_output_is_explained(tmp_path, capsys):
    log = tmp_path / "in.log"
    log.write_text(LINE + "x\n")
    target = tmp_path / "missing" / "out.cef"
    assert main([str(log), "--output", str(target)]) == 1
    assert capsys.readouterr().err == f"syslogcef: {target}: No such file or directory\n"


@pytest.mark.parametrize("proto,kind", [("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)])
@pytest.mark.parametrize("options", [[], ["--multiprocess", "--pool-size", "1"]])
def test_a_port_in_use_is_explained(proto, kind, options):
    with socket.socket(socket.AF_INET, kind) as taken:
        taken.bind(("127.0.0.1", 0))
        if proto == "tcp":
            taken.listen()
        endpoint = f"{proto}:127.0.0.1:{taken.getsockname()[1]}"
        result = run("--listen", endpoint, *options)
    assert result.returncode == 1
    assert result.stderr.decode().strip() == f"syslogcef: cannot listen on {endpoint}: Address already in use"


def test_a_port_in_use_leaves_the_output_alone(tmp_path):
    output = tmp_path / "archive.cef"
    output.write_text("kept\n")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        endpoint = f"tcp:127.0.0.1:{taken.getsockname()[1]}"
        result = run("--listen", endpoint, "--output", output)
    assert result.returncode == 1
    assert result.stderr.decode().strip() == f"syslogcef: cannot listen on {endpoint}: Address already in use"
    assert output.read_text() == "kept\n"


def test_the_service_starts_as_a_receiver(tmp_path):
    # The unit always passes --tail. With INPUT_FILE left empty and --listen in
    # EXTRA_ARGS, as syslogcef.conf describes it, the run ended with an error.
    path = ROOT / "packaging" / "rpm" / "syslogcef.service"
    if not path.exists():
        pytest.skip("packaging/rpm/syslogcef.service is not in this source tree")
    unit = path.read_text()
    command = next(line for line in unit.splitlines() if line.startswith("ExecStart=")).split("=", 1)[1]
    assert command == "/usr/bin/syslogcef $INPUT_FILE --tail --append --output ${OUTPUT_FILE} $EXTRA_ARGS"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    output = tmp_path / "events.cef"
    output.write_text("kept\n")
    settings = {"$INPUT_FILE": [], "${OUTPUT_FILE}": [str(output)], "$EXTRA_ARGS": ["--listen", f"udp:127.0.0.1:{port}"]}
    arguments = [word for part in command.split()[1:] for word in settings.get(part, [part])]
    service = subprocess.Popen(
        [sys.executable, "-m", "syslogcef", *arguments], stderr=subprocess.PIPE,
        cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)},
    )
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            limit = time.monotonic() + 20
            while output.read_text() == "kept\n" and service.poll() is None and time.monotonic() < limit:
                sender.sendto(LINE.encode() + b"started", ("127.0.0.1", port))
                time.sleep(0.1)
        assert service.poll() is None, service.stderr.read().decode()
        records = output.read_text().splitlines()
        assert records[0] == "kept" and records[1].startswith("CEF:0|") and "msg=started" in records[1]
    finally:
        service.kill()
        service.wait(10)
        service.stderr.close()


@pytest.mark.parametrize("lines", [1, 20000])
def test_a_reader_that_stops_early_is_no_error(tmp_path, lines):
    log = tmp_path / "in.log"
    log.write_text((LINE + "x\n") * lines)
    read, write = os.pipe()
    os.close(read)
    try:
        process = subprocess.run([sys.executable, "-m", "syslogcef", str(log)], stdout=write, stderr=subprocess.PIPE, cwd=ROOT, timeout=60)
    finally:
        os.close(write)
    assert (process.returncode, process.stderr) == (141, b"")
