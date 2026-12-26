#!/usr/bin/env bash
# Build the RPM for all RPM distributions into rpms/. See syslog2cef-any.spec.
#
# Needs rpmbuild and Python with pip, on any distribution.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="$(sed -n -E 's/^version = "([^"]+)"/\1/p' "$REPO_ROOT/pyproject.toml")"
TOPDIR="$(mktemp -d)"
trap 'rm -rf "$TOPDIR"' EXIT

bash "$REPO_ROOT/packaging/build-zipapp.sh" "$TOPDIR/syslogcef"
rpmbuild -bb --define "_topdir $TOPDIR" \
    --define "syslog2cef_version $VERSION" \
    --define "syslog2cef_zipapp $TOPDIR/syslogcef" \
    --define "syslog2cef_source $REPO_ROOT" \
    "$REPO_ROOT/packaging/rpm-any/syslog2cef-any.spec"
mkdir -p "$REPO_ROOT/rpms"
cp "$TOPDIR"/RPMS/noarch/*.rpm "$REPO_ROOT/rpms/"
