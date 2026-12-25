#!/usr/bin/env python3
"""Convert public log collections that cannot be part of this repository.

    python tests/samples/fetch.py [--only NAME] [DIRECTORY]

Downloads the collections with git into DIRECTORY (default:
build/outside-samples), converts every line and reports crashes, malformed
records and slow lines. Where a collection says which address each line
holds, the share that syslogcef reports is printed too.

Their licenses do not allow copying them here, or ask for more than a
credit: read the license in each checkout before you use the data for
anything else. The files are read as text only; nothing in them is run.
"""

from __future__ import annotations

import argparse
import collections
import json
import logging
import re
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from syslogcef import convert_line, normalize_event, parse_syslog  # noqa: E402
from syslogcef.api import _guess_mapping  # noqa: E402
from syslogcef.cef import MappingResolver  # noqa: E402

Truth = Dict[str, List[str]]
Sample = Tuple[str, str, Optional[Truth]]

# name -> (repository, commit, files to check out)
SOURCES = {
    "loghub": ("https://github.com/logpai/loghub", "dd61d0952749ee7963bde24220d1be5ede023033", ["/*/*_2k.log", "/LICENSE*"]),
    "fail2ban": ("https://github.com/fail2ban/fail2ban", "749cbebcebb42457b0049b528e27721b779d70ac", ["/fail2ban/tests/files/logs/", "/COPYING"]),
    "elastic": (
        "https://github.com/elastic/integrations", "172996cb5113391b28d001ec4dad6b3134b17b3d",
        ["/packages/*/data_stream/*/_dev/test/pipeline/*.log", "/packages/*/data_stream/*/_dev/test/pipeline/*.log-expected.json", "/LICENSE*"],
    ),
}
FIELDS = {"src": ("source", "ip"), "dst": ("destination", "ip"), "spt": ("source", "port"), "dpt": ("destination", "port")}
SLOW_SECONDS = 1.0
HEADER_RE = re.compile(r"(?<!\\)(?:\\\\)*\|")


def download(name: str, directory: Path) -> Path:
    url, commit, files = SOURCES[name]
    target = directory / name

    def git(*args: str, text: Optional[str] = None) -> str:
        return subprocess.run(["git", "-C", str(target), *args], check=True, input=text, stdout=subprocess.PIPE, text=True).stdout

    if not (target / ".git").exists():
        target.mkdir(parents=True, exist_ok=True)
        git("init", "--quiet")
        git("remote", "add", "origin", url)
        git("sparse-checkout", "set", "--no-cone", "--stdin", text="\n".join(files))
    try:
        if git("rev-parse", "--verify", "--quiet", "HEAD").strip() == commit:
            return target
    except subprocess.CalledProcessError:
        pass
    print(f"downloading {name} from {url}", flush=True)
    git("fetch", "--quiet", "--depth", "1", "--filter=blob:none", "origin", commit)
    git("checkout", "--quiet", "--detach", commit)
    return target


def expected(path: Path) -> Dict[str, Truth]:
    """Original line -> addresses and ports, from an Elastic test."""
    try:
        events = json.loads(Path(f"{path}-expected.json").read_text(encoding="utf-8"))["expected"]
    except (OSError, ValueError, KeyError):
        return {}
    found = {}
    for event in events or []:
        original = ((event or {}).get("event") or {}).get("original")
        if isinstance(original, str):
            values = {name: (event.get(group) or {}).get(key) for name, (group, key) in FIELDS.items() if isinstance(event.get(group), dict)}
            found[original.strip()] = {
                # A field with several values is a list.
                name: [str(item) for item in (value if isinstance(value, list) else [value])]
                for name, value in values.items() if value is not None
            }
    return found


def read(name: str, target: Path) -> Iterator[Sample]:
    pattern = {"loghub": "*/*_2k.log", "fail2ban": "fail2ban/tests/files/logs/**/*", "elastic": "packages/*/data_stream/*/_dev/test/pipeline/*.log"}[name]
    for path in sorted(target.glob(pattern)):
        if not path.is_file() or path.is_symlink():
            continue
        truth = expected(path) if name == "elastic" else {}
        device = path.parts[len(target.parts) + 1] if name == "elastic" else path.stem
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip() and not (name == "fail2ban" and line.startswith("#")):
                yield f"{name}/{device}", line, truth.get(line.strip())


def convert(sample: Sample) -> Dict[str, Any]:
    device, line, truth = sample
    logging.disable(logging.CRITICAL)
    start = time.perf_counter()
    try:
        record = convert_line(line)
        event = normalize_event(parse_syslog(line))
        fields = MappingResolver(_guess_mapping(event)).resolve_raw_extensions(event.as_field_dict())
    except Exception as exc:  # what this script is looking for
        return {"device": device, "line": line, "problem": f"crash: {exc!r}"}
    result: Dict[str, Any] = {"device": device, "line": line, "seconds": time.perf_counter() - start}
    header = HEADER_RE.split(record, maxsplit=7)
    if len(header) != 8 or "\n" in record or "\r" in record or not re.fullmatch(r"10|\d", header[6]):
        result["problem"] = "malformed record"
    elif result["seconds"] > SLOW_SECONDS:
        result["problem"] = f"slow: {result['seconds']:.1f} s"
    result["scores"] = {
        name: "missing" if not reported else "right" if reported in values else "different"
        for name, values in (truth or {}).items()
        # IPv6 addresses have fields of their own.
        for reported in [fields.get(name) or fields.get({"src": "c6a2", "dst": "c6a3"}.get(name, ""))]
    }
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Convert public log collections and report problems.")
    parser.add_argument("directory", nargs="?", type=Path, default=ROOT / "build" / "outside-samples")
    parser.add_argument("--only", choices=sorted(SOURCES), action="append", help="use only this collection; may be repeated")
    args = parser.parse_args()
    samples: List[Sample] = []
    for name in args.only or sorted(SOURCES):
        samples += read(name, download(name, args.directory))
    with ProcessPoolExecutor() as pool:
        results = list(pool.map(convert, samples, chunksize=200))
    problems = [result for result in results if "problem" in result]
    print(f"{len(results)} lines, {len({result['device'] for result in results})} devices, {len(problems)} problems")
    for result in problems[:50]:
        print(f"{result['device']}: {result['problem']}\n  {result['line'][:300]!r}")
    scores = {name: collections.Counter(result["scores"][name] for result in results if name in result.get("scores", {})) for name in FIELDS}
    for name, counts in scores.items():
        if counts:
            print(f"{name}: " + ", ".join(f"{counts[kind]} {kind}" for kind in ("right", "missing", "different")))
    missing = collections.Counter(result["device"] for result in results if result.get("scores", {}).get("src") == "missing")
    if missing:
        print("most lines without their source address: " + ", ".join(f"{device} {count}" for device, count in missing.most_common(15)))
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
