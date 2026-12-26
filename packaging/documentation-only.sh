#!/usr/bin/env bash
# Tell CI whether the last commit changes documentation only: Markdown files
# and docs/. Prints "true" or "false". On a pull request, the last commit is
# the merge of the whole request into main.
#
# Anything else, and a document that is removed or renamed, which a package may
# contain, prints "false": then every test and package build runs.
set -euo pipefail

changes="$(git diff --no-renames --name-status HEAD^1 HEAD)"
[ -n "$changes" ] || { echo false; exit; }

while IFS=$'\t' read -r status file; do
    case "$status:$file" in
        [AM]:*.md | [AM]:docs/*) ;;
        *) echo false; exit ;;
    esac
done <<< "$changes"
echo true
