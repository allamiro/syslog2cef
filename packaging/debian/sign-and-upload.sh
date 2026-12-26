#!/usr/bin/env bash
# Sign the Debian source package in DIR and upload it to mentors.debian.net.
#
# Usage: sign-and-upload.sh DIR [DPUT_OPTION...]    (--simulate uploads nothing)
#
# GPG_PRIVATE_KEY and GPG_PASSPHRASE hold the release key, whose public part is
# set in the account on mentors.debian.net.
set -euo pipefail

cd "$1"
shift
changes=(syslog2cef_*_source.changes)

if grep -q '#ITP' "${changes[0]}"; then
    echo "::notice::Not uploaded: debian/changelog has no ITP bug number yet."
    exit 0
fi
if [ "${GITHUB_REF_TYPE:-}" = tag ] && ! grep -qE "^Version: ${GITHUB_REF_NAME#v}-" "${changes[0]}"; then
    echo "::error::debian/changelog has no entry for $GITHUB_REF_NAME."
    exit 1
fi

GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'gpgconf --kill all; rm -rf "$GNUPGHOME"' EXIT
printf '%s' "$GPG_PASSPHRASE" > "$GNUPGHOME/passphrase"
printf '%s\n' batch "pinentry-mode loopback" "passphrase-file $GNUPGHOME/passphrase" > "$GNUPGHOME/gpg.conf"
printf '%s\n' "$GPG_PRIVATE_KEY" | gpg --import
key="$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr/ {print $10; exit}')"

debsign --no-conf -k"$key" "${changes[0]}"
gpg --verify "${changes[0]}"

cat > "$GNUPGHOME/dput.cf" <<'CONFIG'
[mentors]
fqdn = mentors.debian.net
incoming = /upload
method = https
allow_unsigned_uploads = 0
progress_indicator = 0
allowed_distributions = .*
CONFIG
dput --config "$GNUPGHOME/dput.cf" "$@" mentors "${changes[0]}"
