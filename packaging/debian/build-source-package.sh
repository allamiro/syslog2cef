#!/usr/bin/env bash
# Build the source package for the official Debian archive, on Debian sid.
#
# Usage: build-source-package.sh OUTDIR
#
# The upstream tarball is the git tag of the version in
# packaging/debian/official/debian/changelog, or HEAD while a version that is
# being released has no tag. OUTDIR gets the .dsc and the
# _source.changes file to sign and upload, and the .deb built from them.
# See packaging/debian/official/README.md.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PACKAGING="$REPO_ROOT/packaging/debian/official/debian"
mkdir -p "$1"
OUTDIR="$(cd "$1" && pwd)"

VERSION="$(dpkg-parsechangelog -l "$PACKAGING/changelog" -S Version)"
UPSTREAM="${VERSION%-*}"
WORK="$(mktemp -d)"
TREE="$WORK/syslog2cef-$UPSTREAM"

REF="v$UPSTREAM"
git -C "$REPO_ROOT" rev-parse -q --verify "refs/tags/$REF" >/dev/null || REF=HEAD

# The number of the ITP bug is known only after the first report to Debian.
LINTIAN=(-EviIL +pedantic --fail-on "error,warning")
if grep -q '#ITP' "$PACKAGING/changelog"; then
    echo "Put the number of the ITP bug in debian/changelog before the upload." >&2
    LINTIAN+=(--suppress-tags "initial-upload-closes-no-bugs,wrong-bug-number-in-closes")
fi

# gzip -n leaves the time out, so the same tag always gives the same file.
git -C "$REPO_ROOT" archive --format=tar --prefix="syslog2cef-$UPSTREAM/" "$REF" \
    | gzip -9n > "$WORK/syslog2cef_$UPSTREAM.orig.tar.gz"
tar -xzf "$WORK/syslog2cef_$UPSTREAM.orig.tar.gz" -C "$WORK"
cp -R "$PACKAGING" "$TREE/debian"

cd "$TREE"
dpkg-buildpackage --build=source --unsigned-source --unsigned-changes -sa
dpkg-buildpackage --build=binary --unsigned-changes
cp "$WORK"/syslog2cef_"$UPSTREAM"* "$OUTDIR/"
lintian "${LINTIAN[@]}" "$WORK"/syslog2cef_*.changes | tee "$OUTDIR/lintian.txt"
