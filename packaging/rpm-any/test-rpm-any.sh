#!/bin/sh
# Install the RPM on the distribution this runs on, use it, and remove it.
#
# Usage: test-rpm-any.sh FILE.rpm [PUBLIC-KEY]
#
# As root, in a throwaway container. With a key, the signature is checked too.
set -eu

# shellcheck source=/dev/null
. /etc/os-release
echo "== $PRETTY_NAME"
if [ -n "${2:-}" ]; then
    rpm --import "$2"
    LC_ALL=C rpm --checksig -v "$1"
    LC_ALL=C rpm --checksig -v "$1" | grep -qi 'signature.*: OK' || { echo "no valid signature"; exit 1; }
fi
if command -v zypper >/dev/null; then
    zypper --non-interactive --quiet install --allow-unsigned-rpm "$1" >/tmp/install.log 2>&1 || { tail -20 /tmp/install.log; exit 1; }
else
    dnf -y install "$1" >/tmp/install.log 2>&1 || { tail -20 /tmp/install.log; exit 1; }
fi

rpm -q syslog2cef
out="$(echo '<166>Dec 24 10:11:12 fw1 %ASA-4-106023: Deny tcp src outside:198.51.100.7/5555 dst inside:192.0.2.2/443 by access-group "out_in"' | syslogcef --strict)"
case $out in
    'CEF:0|Cisco|ASA|'*' src=198.51.100.7 '*) echo "converts" ;;
    *) echo "wrong output: $out"; exit 1 ;;
esac
syslogcef --help | grep -q '^usage: syslogcef ' || { echo "wrong name in --help"; exit 1; }
seq 1 2000 | sed 's/.*/<38>Dec 24 10:11:12 bastion sshd[1]: Failed password for root from 192.0.2.4 port & ssh2/' >/tmp/lines
[ "$(syslogcef --multiprocess --pool-size 2 /tmp/lines | grep -c ' act=denied ')" -eq 2000 ] || { echo "--multiprocess lost lines"; exit 1; }
getent passwd syslogcef >/dev/null || { echo "no system user"; exit 1; }
if rpm -V syslog2cef | grep -v /var/log/syslogcef; then echo "installed files differ"; exit 1; fi

rpm -e syslog2cef
for file in /usr/bin/syslogcef /usr/lib/syslog2cef /etc/syslogcef; do
    if [ -e "$file" ]; then echo "$file is left behind"; exit 1; fi
done
echo "removed"
