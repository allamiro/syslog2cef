"""The README and the guides say what the program does."""

from __future__ import annotations

import html
import importlib.util
import json
import re
from pathlib import Path

import pytest

from syslogcef import convert_line
from syslogcef.custom import isolated_patterns, load_patterns

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/allamiro/syslog2cef/"
GUIDES = [ROOT / "README.md", ROOT / "CONTRIBUTING.md", *sorted((ROOT / "docs").glob("*.md"))]

pytestmark = pytest.mark.skipif(
    not (ROOT / "docs").is_dir() or not (ROOT / "CONTRIBUTING.md").is_file(), reason="needs a source checkout"
)


def _shown(picture: str, name: str) -> list[str]:
    """The text lines of the group ``name`` in an SVG picture."""
    group = re.search(rf'(?s)<g id="{name}">(.*?)</g>', (ROOT / "docs" / picture).read_text(encoding="utf-8"))[1]
    return [html.unescape(re.sub(r"<[^>]+>", "", line)) for line in re.findall(r"(?s)<text.*?</text>", group)]


@pytest.mark.parametrize("picture", ["demo.svg", "demo-small.svg"])
@pytest.mark.parametrize("number", [1, 2, 3])
def test_the_picture_shows_the_real_output(picture, number):
    record = convert_line(" ".join(_shown(picture, f"in{number}")))
    header, *fields = _shown(picture, f"out{number}")
    start, end = header.split("…")
    assert record.startswith(start)
    assert end in record
    for pair in " ".join(fields).split():
        assert f" {pair} " in record, pair


def _pictures():
    spec = importlib.util.spec_from_file_location("pictures", ROOT / "docs" / "pictures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_pictures_show_what_the_program_prints(tmp_path):
    # They are drawn from the output of the program. One that differs from
    # its file means the output changed: run "python docs/pictures.py".
    drawn = _pictures().draw_all(tmp_path)
    assert len(drawn) == 20
    stale = [
        str(path.relative_to(tmp_path)) for path in drawn
        if (ROOT / "docs" / path.relative_to(tmp_path)).read_text(encoding="utf-8") != path.read_text(encoding="utf-8")
    ]
    assert not stale


def test_the_readme_shows_every_picture():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    for name in _pictures().PICTURES:
        for suffix in ("", "-small"):
            assert f"/main/docs/{name}{suffix}.svg" in text
    assert sorted(path.stem for path in (ROOT / "docs" / "pictures").glob("*.svg")) == sorted(
        f"{name.split('/')[1]}{suffix}" for name in _pictures().PICTURES if "/" in name for suffix in ("", "-small")
    )


def test_the_pattern_file_in_the_readme_works(tmp_path):
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    example = json.loads(re.search(r"(?s)```json\n(.*?)```", text)[1])
    path = tmp_path / "door.json"
    path.write_text(json.dumps(example), encoding="utf-8")
    [pattern] = example["patterns"]
    with isolated_patterns():
        assert load_patterns(path) == 1
        for sample in pattern["examples"]:
            record = convert_line(sample["line"])
            assert record.startswith("CEF:0|Acme|Door|")
            for key, value in sample["expect"].items():
                assert f" {key}={value} " in record


def _anchors(path: Path) -> set[str]:
    text = re.sub(r"(?s)```.*?```", "", path.read_text(encoding="utf-8"))
    titles = (re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t) for t in re.findall(r"(?m)^#{1,6} (.+)$", text))
    return {re.sub(r"[^\w\- ]", "", t.strip().lower()).replace(" ", "-") for t in titles}


@pytest.mark.parametrize("guide", GUIDES, ids=lambda p: p.name)
def test_links_between_the_guides_lead_somewhere(guide):
    text = re.sub(r"(?s)```.*?```", "", guide.read_text(encoding="utf-8"))
    broken = []
    for pair in re.findall(r"\]\(([^)\s]+)\)|(?:href|srcset|src)=\"([^\"]+)\"", text):
        link = pair[0] or pair[1]
        base = guide.parent
        for prefix in (REPO + "blob/main/", REPO + "tree/main/", "https://raw.githubusercontent.com/allamiro/syslog2cef/main/"):
            if link.startswith(prefix):
                link, base = link[len(prefix):], ROOT
        if re.match(r"[a-z]+:", link):
            continue
        name, _, anchor = link.partition("#")
        target = base / name if name else guide
        if not target.exists() or (anchor and target.suffix == ".md" and anchor not in _anchors(target)):
            broken.append(link)
    assert not broken
