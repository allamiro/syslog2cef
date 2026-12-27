"""Draws the terminal pictures of the README from what the program prints.

    python docs/pictures.py

Every picture comes in two widths: one for a desktop and one, with the name
ending in ``-small``, for a phone. ``tests/test_documentation.py`` draws them
again and compares, so a change of the output shows up as a failing test.
"""

from __future__ import annotations

import contextlib
import html
import io
import re
import sys
import tempfile
from pathlib import Path
from typing import Iterable, List, NamedTuple, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))

from syslogcef import convert_line  # noqa: E402
from syslogcef.cli import main  # noqa: E402

# Two files as they are found on a log server. Every line states its year, so
# that the pictures are the same whenever they are drawn.
SECURE = """\
2026-12-24T10:11:09.874120+00:00 web1 sshd[2198]: Accepted publickey for deploy from 198.51.100.24 port 50022 ssh2
2026-12-24T10:11:14.201943+00:00 web1 sshd[2214]: Failed password for root from 203.0.113.9 port 52144 ssh2
"""
FIREWALL = """\
Dec 24 2026 10:11:15 fw1 : %ASA-2-106006: Deny inbound UDP from 198.51.100.7/5353 to 192.0.2.2/53 on interface outside
<189>date=2026-12-24 time=10:11:16 devname="fg1" logid="0000000013" type="traffic" srcip=192.0.2.15 dstip=198.51.100.20 dstport=443 action="accept"
"""
FILES = {"/var/log/secure": SECURE, "/var/log/firewall.log": FIREWALL}

Span = Tuple[str, str]  # class, text
Row = List[Span]

# The width of a character in Menlo, as a part of the font size. Every row
# states its length, so that other fonts take the same room.
ADVANCE = 0.602


class Size(NamedTuple):
    suffix: str
    width: int
    margin: int
    font: int
    step: int   # from one row to the next
    bar: int    # height of the title bar

    @property
    def character(self) -> float:
        return self.font * ADVANCE

    @property
    def columns(self) -> int:
        return int((self.width - 2 * self.margin) / self.character)


WIDE = Size("", 1120, 28, 17, 26, 40)
SMALL = Size("-small", 440, 18, 15, 22, 36)
SIZES = (WIDE, SMALL)

COLOURS = """\
.t{font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif;font-weight:600;fill:#94a3b8}
.m{fill:#94a3b8}.h{fill:#38bdf8;font-weight:700}.s{fill:#7dd3fc}.d{fill:#c4b5fd}.u{fill:#6ee7b7}.a{fill:#fcd34d}
.p{fill:#34d399;font-weight:700}.c{fill:#f8fafc;font-weight:700}"""

# What a value means decides its colour: who sent, who received, which user,
# which verdict.
MEANING = {"src": "s", "spt": "s", "dst": "d", "dpt": "d", "suser": "u", "duser": "u", "act": "a"}
_KEY_RE = re.compile(r"(?:(?<= )|^)([A-Za-z0-9_.]+)=")


# --- what the program prints --------------------------------------------------

def run(arguments: Sequence[str], stdin: str = "") -> Tuple[str, str]:
    """Run the command line on the two files; returns what it printed."""
    with tempfile.TemporaryDirectory() as folder:
        for name, text in FILES.items():
            (Path(folder) / Path(name).name).write_text(text, encoding="utf-8")
        local = [str(Path(folder) / Path(a).name) if a in FILES or a == "events.cef" else a for a in arguments]
        out, err = io.StringIO(), io.StringIO()
        before = sys.stdin
        sys.stdin = io.StringIO(stdin)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = main(local)
        finally:
            sys.stdin = before
        if status:
            raise RuntimeError(f"syslogcef {' '.join(arguments)} ended with status {status}: {err.getvalue()}")
        return out.getvalue(), err.getvalue()


def last_line(name: str) -> str:
    return FILES[name].splitlines()[-1]


# --- rows of coloured text ----------------------------------------------------

def record(line: str) -> Row:
    """A CEF record, coloured by what its parts mean."""
    if not line.startswith("CEF:"):
        return [("", line)]
    row: Row = []
    head = re.match(r"CEF:\d+(?:\|(?:[^|\\]|\\.)*){6}\|", line)
    end = head.end() if head else 0
    for index, part in enumerate(re.split(r"(?<!\\)(\|)", line[:end])):
        if part:
            row.append(("m" if part == "|" else "h" if index == 0 else "", part))
    rest = line[end:]
    raw = rest.find(" cs1Label=rawEvent ")
    keys = list(_KEY_RE.finditer(rest if raw < 0 else rest[:raw]))
    for number, key in enumerate(keys):
        stop = keys[number + 1].start() if number + 1 < len(keys) else (len(rest) if raw < 0 else raw)
        row.append(("m", key.group(0)))
        row.append((MEANING.get(key.group(1), ""), rest[key.end():stop]))
    if raw >= 0:
        row.append(("m", rest[raw:]))  # the copy of the line itself
    return row


def labelled(line: str) -> Row:
    """A line of --explain or --stats: the label is quiet."""
    label = re.match(r"(---.*|\s*[\w .()]+?(?::| =)\s*)", line)
    if not label:
        return [("", line)]
    rest = line[label.end():]
    return [("m", label.group(0)), *(record(rest) if rest.startswith("CEF:") else [("", rest)])]


def wrap(row: Row, columns: int) -> List[Row]:
    """Break a row where the terminal would: after ``columns`` characters."""
    rows: List[Row] = [[]]
    room = columns
    for name, text in row:
        while text:
            if not room:
                rows.append([])
                room = columns
            rows[-1].append((name, text[:room]))
            taken = min(room, len(text))
            text, room = text[taken:], room - taken
    return rows


def command(text: str, columns: int) -> List[Row]:
    """A command after its prompt, continued with a backslash where it is long."""
    parts: List[str] = []
    for word in text.split(" "):
        # An option stays on one line with its value.
        if parts and parts[-1].rsplit(" ", 1)[-1].startswith("--") and not word.startswith(("-", "|")):
            parts[-1] += " " + word
        else:
            parts.append(word)
    lines, line = [], "$"
    for part in parts:
        if len(line) + 1 + len(part) > columns - 2 and line.strip() != "$" and line.strip():
            lines.append(line + " \\")
            line = "   "
        line += " " + part
    lines.append(line)
    return [[("p", line[:2]), ("c", line[2:])] if number == 0 else [("c", line)] for number, line in enumerate(lines)]


def output(text: str, columns: int, colour=record) -> List[Row]:
    return [part for line in text.splitlines() for part in wrap(colour(line), columns)]


# --- drawing ------------------------------------------------------------------

def text_of(row: Row) -> str:
    return "".join(text for _name, text in row)


def draw_row(size: Size, y: float, row: Row, x: Optional[float] = None) -> str:
    text = text_of(row)
    lead = len(text) - len(text.lstrip(" "))
    length = len(text.strip(" "))
    if not length:
        return ""
    parts, seen = [], 0
    for name, piece in row:
        start, seen = seen, seen + len(piece)
        piece = piece[max(0, lead - start):max(0, lead + length - start)]
        if piece:
            parts.append(f'<tspan class="{name}">{html.escape(piece, False)}</tspan>' if name else html.escape(piece, False))
    left = (size.margin if x is None else x) + lead * size.character
    return f'<text x="{left:g}" y="{y:g}" textLength="{length * size.character:.1f}">{"".join(parts)}</text>'


class Terminal(NamedTuple):
    title: str                  # in the bar of the window; empty where a heading says it
    rows: List[Optional[Row]]   # None is half a row of room
    running: bool = False       # the command has not ended: show the cursor


def draw_terminal(size: Size, top: float, terminal: Terminal) -> Tuple[str, float]:
    """One window; returns it and its height."""
    y = top + size.bar + size.step + 6
    body = []
    for row in terminal.rows:
        if row is None:
            y += size.step / 2
            continue
        body.append(draw_row(size, y, row))
        y += size.step
    if terminal.running:
        body.append(f'<rect class="blink" x="{size.margin}" y="{y - size.font + 2:g}" width="{size.character:.1f}" height="{size.font}" fill="#e2e8f0"/>')
        y += size.step
    height = y - size.step + 22 - top
    w, bar = size.width, size.bar
    chrome = (
        f'<rect x="1" y="{top + 1:g}" width="{w - 2}" height="{height - 2:g}" rx="14" fill="#0f172a" stroke="#334155" stroke-width="2"/>'
        f'<path d="M2 {top + bar:g}V{top + 15:g}A13 13 0 0 1 15 {top + 2:g}H{w - 15}A13 13 0 0 1 {w - 2} {top + 15:g}V{top + bar:g}Z" fill="#1e293b"/>'
        + "".join(f'<circle cx="{24 + 20 * n}" cy="{top + bar / 2 + 1:g}" r="6" fill="{fill}"/>' for n, fill in enumerate(("#f87171", "#fbbf24", "#34d399")))
    )
    if terminal.title:
        chrome += f'<text x="{w / 2:g}" y="{top + bar / 2 + 6:g}" text-anchor="middle" class="t" style="font-size:14px">{html.escape(terminal.title, False)}</text>'
    return chrome + "\n" + "\n".join(part for part in body if part), height


def draw_link(size: Size, top: float, label: str) -> Tuple[str, float]:
    """An arrow from one window down to the next, with what travels along it."""
    middle, height = size.width / 2, 52
    return (
        f'<path d="M{middle:g} {top + 8:g}V{top + height - 12:g}" stroke="#475569" stroke-width="2"/>'
        f'<path d="M{middle - 8:g} {top + height - 20:g}l8 10 8-10" fill="none" stroke="#38bdf8" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>'
        f'<text x="{middle + 20:g}" y="{top + height / 2 + 4:g}" class="t" style="font-size:14px;fill:#64748b">{html.escape(label, False)}</text>'
    ), height


def picture(size: Size, title: str, description: str, parts: Iterable[object], style: str = "") -> str:
    y, body = 0.0, []
    for part in parts:
        drawn, height = draw_terminal(size, y, part) if isinstance(part, Terminal) else draw_link(size, y, str(part))
        body.append(drawn)
        y += height
    blink = "@media (prefers-reduced-motion:no-preference){.blink{animation:blink 1.2s steps(1) infinite}@keyframes blink{50%{opacity:0}}}"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{size.width}" height="{y:g}" viewBox="0 0 {size.width} {y:g}" role="img" aria-labelledby="title desc">
<title id="title">{html.escape(title, False)}</title>
<desc id="desc">{html.escape(description, False)}</desc>
<style>text{{font:{size.font}px Menlo,Consolas,'DejaVu Sans Mono',monospace;fill:#e2e8f0;white-space:pre}}
{COLOURS}
{style or blink}</style>
{chr(10).join(body)}
</svg>
"""


# --- the pictures of "Run it" -------------------------------------------------

def pipe(size: Size) -> str:
    line = last_line("/var/log/secure")
    out, _ = run([], stdin=line + "\n")
    return picture(size, "syslogcef reading one line from a pipe", (
        "The last line of /var/log/secure, a refused login, is piped into syslogcef, "
        "which prints it as one CEF record with the address, the port, the user and the verdict in named fields."
    ), [Terminal("", [
        *command("tail -n 1 /var/log/secure", size.columns),
        *output(line, size.columns),
        None,
        *command("tail -n 1 /var/log/secure | syslogcef", size.columns),
        *output(out, size.columns),
    ])])


def files(size: Size) -> str:
    arguments = ["/var/log/secure", "/var/log/firewall.log", "--output", "events.cef", "--stats"]
    out, err = run(arguments)
    assert not out
    return picture(size, "syslogcef converting two files", (
        "syslogcef converts two log files into one file of CEF records and, with --stats, "
        "reports how many lines it read and which parser recognized them."
    ), [Terminal("", [
        *command("syslogcef " + " ".join(arguments), size.columns),
        *output(err, size.columns, labelled),
    ])])


def follow(size: Size) -> str:
    arguments = ["/var/log/secure", "/var/log/firewall.log"]
    out, _ = run(arguments)
    shown = [line for line in out.splitlines() if "|Linux|" in line][-1:] + [line for line in out.splitlines() if "|Cisco|" in line]
    return picture(size, "syslogcef following two files", (
        "syslogcef follows two log files with --tail and prints a CEF record for every new line, "
        "here a refused login and a connection that a Cisco ASA firewall denied."
    ), [Terminal("", [
        *command("syslogcef --tail " + " ".join(arguments), size.columns),
        *output("\n".join(shown), size.columns),
    ], running=True)])


def network(size: Size) -> str:
    line = last_line("/var/log/firewall.log")
    return picture(size, "syslogcef receiving over UDP and forwarding over TLS", (
        "A FortiGate firewall sends a log line over UDP. syslogcef receives it on port 514 "
        "and forwards it as a CEF record over TLS to a SIEM."
    ), [
        Terminal("A firewall sends", output(line, size.columns)),
        "UDP, port 514",
        Terminal("syslogcef receives and forwards", command(
            "syslogcef --listen udp:514 --allow-from 192.0.2.0/24 --send tls://siem.example.com:6514 --send-ca ca-chain.pem",
            size.columns,
        ), running=True),
        "TLS, port 6514",
        Terminal("The SIEM receives", output(convert_line(line), size.columns)),
    ])


def container(size: Size) -> str:
    out, _ = run([], stdin=last_line("/var/log/secure") + "\n")
    return picture(size, "syslogcef running in a container", (
        "The same conversion with the container image: a line is piped into docker run, which prints the CEF record."
    ), [Terminal("", [
        *command("tail -n 1 /var/log/secure | docker run --rm -i ghcr.io/allamiro/syslog2cef", size.columns),
        *output(out, size.columns),
    ])])


# The fields of --explain that the picture shows; "…" stands for the others.
EXPLAINED = ("act", "app", "duser", "dvcpid", "spt", "src")
LEFT_OUT = [("m", "  …")]


def explain(size: Size) -> str:
    out, _ = run(["--explain"], stdin=last_line("/var/log/secure") + "\n")
    rows: List[Row] = []
    for line in out.splitlines():
        field = re.match(r"  ([\w.]+) = ", line)
        if field and field.group(1) not in EXPLAINED:
            if rows[-1] != LEFT_OUT:
                rows.append(LEFT_OUT)
            continue
        rows.extend(wrap(labelled(line), size.columns))
    return picture(size, "syslogcef explaining how it read a line", (
        "With --explain, syslogcef names the parser and the mapping it chose for a line, "
        "lists the fields it read, and prints the CEF record."
    ), [Terminal("", [*command("tail -n 1 /var/log/secure | syslogcef --explain", size.columns), *rows])])


# --- the picture at the top ---------------------------------------------------

# {s:..} sender, {d:..} receiver, {u:..} user, {a:..} verdict, {h:..} start of a record, {m:..} quiet.
# Shortened by hand; tests/test_documentation.py compares each with the real record.
ARRIVING = {
    WIDE: [
        (["{m:<162>}%ASA-2-106006: {a:Deny} inbound UDP from {s:198.51.100.7/5353} to {d:192.0.2.2/53} on interface outside"],
         ["{h:CEF:0}{m:|}Cisco{m:|}ASA{m:|}auto{m:|}asa.ASA-2-106006{m:|}%ASA-2-106006: Deny inbound UDP from …{m:|}7{m:|}",
          "{m:act=}{a:denied} {m:proto=}UDP {m:src=}{s:198.51.100.7} {m:spt=}{s:5353} {m:dst=}{d:192.0.2.2} {m:dpt=}{d:53}"]),
        (["{m:<38>}Dec 24 10:11:14 web1 sshd[2214]: {a:Failed} password for {u:root} from {s:203.0.113.9} port {s:52144} ssh2"],
         ["{h:CEF:0}{m:|}Linux{m:|}Syslog{m:|}auto{m:|}linux.syslog{m:|}Failed password for root from …{m:|}2{m:|}",
          "{m:act=}{a:denied} {m:src=}{s:203.0.113.9} {m:spt=}{s:52144} {m:duser=}{u:root}"]),
        (['{m:<189>}logid="0000000013" type="traffic" srcip={s:192.0.2.15} dstip={d:198.51.100.20} dstport={d:443} action="{a:accept}"'],
         ['{h:CEF:0}{m:|}Fortinet{m:|}FortiGate{m:|}auto{m:|}fortinet.0000000013{m:|}logid="0000000013" type="traffic" …{m:|}3{m:|}',
          "{m:src=}{s:192.0.2.15} {m:dst=}{d:198.51.100.20} {m:dpt=}{d:443} {m:act=}{a:accept} {m:cat=}traffic"]),
    ],
    SMALL: [
        (["{m:<162>}%ASA-2-106006: {a:Deny} inbound UDP", "from {s:198.51.100.7/5353} to {d:192.0.2.2/53}", "on interface outside"],
         ["{h:CEF:0}{m:|}Cisco{m:|}ASA{m:|}auto{m:|}asa.ASA-2-106006{m:|}…{m:|}7{m:|}",
          "{m:act=}{a:denied} {m:proto=}UDP {m:src=}{s:198.51.100.7}", "{m:spt=}{s:5353} {m:dst=}{d:192.0.2.2} {m:dpt=}{d:53}"]),
        (["{m:<38>}Dec 24 10:11:14 web1 sshd[2214]:", "{a:Failed} password for {u:root}", "from {s:203.0.113.9} port {s:52144} ssh2"],
         ["{h:CEF:0}{m:|}Linux{m:|}Syslog{m:|}auto{m:|}linux.syslog{m:|}…{m:|}2{m:|}",
          "{m:act=}{a:denied} {m:src=}{s:203.0.113.9}", "{m:spt=}{s:52144} {m:duser=}{u:root}"]),
        (['{m:<189>}logid="0000000013" type="traffic"', "srcip={s:192.0.2.15} dstip={d:198.51.100.20}", 'dstport={d:443} action="{a:accept}"'],
         ["{h:CEF:0}{m:|}Fortinet{m:|}FortiGate{m:|}auto{m:|}…{m:|}3{m:|}",
          "{m:src=}{s:192.0.2.15} {m:dst=}{d:198.51.100.20}", "{m:dpt=}{d:443} {m:act=}{a:accept} {m:cat=}traffic"]),
    ],
}
TYPED = "syslogcef --listen udp:514 --send tcp://siem.example.com:514"
KEY = 0.04       # seconds for a character of the command
ARRIVES = 3.0    # seconds from one line to the next
SHOWN = 4.5      # seconds the finished picture stays


def marked(text: str) -> Row:
    row: Row = []
    position = 0
    for mark in re.finditer(r"\{([sduahm]):([^}]*)\}", text):
        row += [("", text[position:mark.start()]), (mark.group(1), mark.group(2))]
        position = mark.end()
    return [(name, piece) for name, piece in [*row, ("", text[position:])] if piece]


def top(size: Size) -> str:
    """Three lines arrive one after the other, and each becomes a record."""
    x, w = size.margin, size.width
    typed = command(TYPED, size.columns)
    lengths = [len(text_of(row)) - (2 if number == 0 else 0) for number, row in enumerate(typed)]
    typing = sum(lengths) * KEY
    first = 0.5 + typing + 0.6                  # the first line arrives
    end = first + 2 * ARRIVES + 1.6 + SHOWN     # everything fades
    total = end + 1.2

    def at(seconds: float) -> str:
        return f"{seconds / total * 100:.2f}%"

    def appears(name: str, start: float, rise: int) -> str:
        return (
            f"@keyframes {name}{{0%,{at(start)}{{opacity:0;transform:translateY({rise}px);animation-timing-function:cubic-bezier(.23,1,.32,1)}}"
            f"{at(start + .45)},{at(end)}{{opacity:1;transform:none}}{at(end + .4)},100%{{opacity:0;transform:none}}}}"
        )

    rules = [f"#typed{{animation:typed {total:g}s infinite}}", f"@keyframes typed{{0%,{at(end)}{{opacity:1}}{at(end + .4)},99.9%{{opacity:0}}}}"]
    body, y, started = [], size.bar + size.step + 6, 0.5
    keys = []
    for number, row in enumerate(typed):
        skip = 2 if number == 0 else 0
        left, travel = x + skip * size.character, lengths[number] * size.character
        keys.append(draw_row(size, y, row))
        box = f'x="{left:g}" y="{y - size.font + 1:g}" height="{size.font + 5}"'
        keys.append(f'<rect id="hide{number}" class="hide" {box} width="{travel + 4:.1f}" fill="#0f172a"/>')
        keys.append(f'<rect id="key{number}" class="hide" {box} width="{size.character:.1f}" fill="#e2e8f0"/>')
        stopped = started + lengths[number] * KEY
        last = number == len(typed) - 1
        shown_from = "" if number == 0 else f"0%,{at(started - .05)}{{opacity:0}}"
        rules += [
            f"@keyframes move{number}{{0%,{at(started)}{{transform:none;animation-timing-function:steps({lengths[number]})}}"
            f"{at(stopped)},99.9%{{transform:translateX({travel:.1f}px)}}}}",
            f"@keyframes show{number}{{{shown_from}{at(started)},{at(stopped + (.3 if last else 0))}{{opacity:1}}"
            f"{at(stopped + (.35 if last else .05))},100%{{opacity:0}}}}",
            f"#hide{number}{{opacity:1;animation:move{number} {total:g}s infinite}}"
            f"#key{number}{{animation:move{number} {total:g}s infinite,show{number} {total:g}s infinite}}",
        ]
        started = stopped
        y += size.step
    body.append(f'<g id="typed">{"".join(keys)}</g>')

    def label(text: str, baseline: float) -> str:
        return f'<text x="{x}" y="{baseline:g}" class="t" style="font-size:15px">{text}</text>'

    lines = ARRIVING[size]
    for number in range(3):
        start = first + ARRIVES * number
        rules += [
            f"#in{number + 1}{{animation:in{number + 1} {total:g}s infinite}}#out{number + 1}{{animation:out{number + 1} {total:g}s infinite}}"
            f"#on{number + 1}{{animation:on{number + 1} {total:g}s infinite}}",
            appears(f"in{number + 1}", start, -6), appears(f"out{number + 1}", start + 1.1, -8),
            f"@keyframes on{number + 1}{{0%,{at(start)}{{opacity:0}}{at(start + .2)},{at(start + 1.5)}{{opacity:1}}{at(start + 2)},100%{{opacity:0}}}}",
        ]
    if size is WIDE:
        y += 14
        body.append(label("Syslog in", y))
        for number, (raw, _record) in enumerate(lines):
            baseline = y + 32 + 34 * number
            body.append(f'<rect id="on{number + 1}" class="on" x="{x - 14}" y="{baseline - 22:g}" width="{w - 2 * x + 28}" height="32" rx="6"/>')
            body.append(f'<g id="in{number + 1}">{draw_row(size, baseline, marked(raw[0]))}</g>')
        y += 130
        body.append(
            f'<path d="M{x} {y:g}H{w / 2 - 22:g}M{w / 2 + 22:g} {y:g}H{w - x}" stroke="#334155" stroke-width="1.5"/>'
            f'<path d="M{w / 2 - 9:g} {y - 5:g}l9 10 9-10" fill="none" stroke="#38bdf8" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>'
        )
        y += 36
        body.append(label("CEF out", y))
        for number, (_raw, shown) in enumerate(lines):
            baseline = y + 32 + 66 * number
            body.append(f'<g id="out{number + 1}">{draw_row(size, baseline, marked(shown[0]))}{draw_row(size, baseline + 25, marked(shown[1]))}</g>')
        height = y + 32 + 66 * 2 + 25 + 26
    else:
        y += 8
        for number, (raw, shown) in enumerate(lines):
            body.append(f'<rect id="on{number + 1}" class="on" x="{x - 9}" y="{y - 19:g}" width="{w - 2 * x + 18}" height="74" rx="6"/>')
            body.append(f'<g id="in{number + 1}">' + "".join(draw_row(size, y + 21 * n, marked(r)) for n, r in enumerate(raw)) + "</g>")
            y += 76
            body.append(
                f'<g id="out{number + 1}"><rect x="{x}" y="{y - 14:g}" width="3" height="61" rx="1.5" fill="#38bdf8"/>'
                + "".join(draw_row(size, y + 21 * n, marked(r), x + 13) for n, r in enumerate(shown)) + "</g>"
            )
            y += 86
            if number < 2:
                body.append(f'<path d="M{x} {y - 28:g}H{w - x}" stroke="#334155" stroke-width="1.5"/>')
                y += 4
        height = y - 24
    style = (
        ".on{fill:#1e293b;opacity:0}.hide{opacity:0}\n"
        "/* Without motion the picture shows the finished result. */\n"
        "@media (prefers-reduced-motion:no-preference){\n" + "\n".join(rules) + "\n}"
    )
    bar = size.bar
    chrome = (
        f'<rect x="1" y="1" width="{w - 2}" height="{height - 2:g}" rx="14" fill="#0f172a" stroke="#334155" stroke-width="2"/>'
        f'<path d="M2 {bar}V15A13 13 0 0 1 15 2H{w - 15}A13 13 0 0 1 {w - 2} 15V{bar}Z" fill="#1e293b"/>'
        + "".join(f'<circle cx="{24 + 20 * n}" cy="{bar / 2 + 1:g}" r="6" fill="{fill}"/>' for n, fill in enumerate(("#f87171", "#fbbf24", "#34d399")))
        + f'<text x="{w / 2:g}" y="{bar / 2 + 6:g}" text-anchor="middle" class="t" style="font-size:14px">syslog2cef</text>'
    )
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{height:g}" viewBox="0 0 {w} {height:g}" role="img" aria-labelledby="title desc">
<title id="title">syslogcef converting three log lines to CEF</title>
<desc id="desc">The command syslogcef --listen udp:514 is typed. A Cisco ASA denial, a refused Linux login and a FortiGate traffic log arrive one after the other. Each one becomes a CEF record with the vendor, the addresses, the ports, the user and the verdict in named fields.</desc>
<style>text{{font:{size.font}px Menlo,Consolas,'DejaVu Sans Mono',monospace;fill:#e2e8f0;white-space:pre}}
{COLOURS}
{style}</style>
{chrome}
{chr(10).join(body)}
</svg>
"""


PICTURES = {
    "demo": top,
    "pictures/pipe": pipe,
    "pictures/files": files,
    "pictures/follow": follow,
    "pictures/network": network,
    "pictures/container": container,
    "pictures/explain": explain,
}


def draw_all(folder: Path) -> List[Path]:
    """Write every picture below ``folder``; returns the files."""
    written = []
    for name, draw in PICTURES.items():
        for size in SIZES:
            target = folder / f"{name}{size.suffix}.svg"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(draw(size), encoding="utf-8")
            written.append(target)
    return written


if __name__ == "__main__":
    for path in draw_all(ROOT):
        print(path.relative_to(ROOT.parent))
