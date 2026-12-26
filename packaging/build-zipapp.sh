#!/usr/bin/env bash
# Build the standalone program, one file that runs with any Python 3.9+.
#
# Usage: build-zipapp.sh OUTFILE
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

python3 -m pip install "$REPO_ROOT" --target "$STAGE/app" --no-compile --no-deps --quiet
rm -rf "$STAGE"/app/bin "$STAGE"/app/*.dist-info
python3 -m zipapp "$STAGE/app" -m "syslogcef.cli:main" -p "/usr/bin/env python3" -c -o "$1"

cef="$(echo '<166>Jan  1 12:34:56 fw1 %ASA-6-302013: Built inbound src=192.0.2.4' | python3 "$1")"
[[ $cef == "CEF:0|Cisco|ASA|"* ]] || { echo "the standalone program does not convert: $cef" >&2; exit 1; }
