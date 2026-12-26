#!/bin/sh
# Remove the RPM while its services run; nothing may stay enabled or running.
#
# Usage: test-service-removal.sh FILE.rpm
#
# As root, in a throwaway container that runs systemd.
set -eu

dnf -y install "$1" >/tmp/install.log 2>&1 || { tail -20 /tmp/install.log; exit 1; }
echo '<13>app: hello' >/var/log/messages
for name in one two; do
    printf 'INPUT_FILE=/var/log/messages\nOUTPUT_FILE=/var/log/syslogcef/%s.cef\n' "$name" >"/etc/syslogcef/conf.d/$name.conf"
done
systemctl enable --now syslogcef syslogcef@one syslogcef@two
sleep 2
systemctl is-active syslogcef syslogcef@one syslogcef@two

dnf -y remove syslog2cef >/tmp/remove.log 2>&1 || { tail -20 /tmp/remove.log; exit 1; }
if pgrep -f /usr/lib/syslog2cef/syslogcef; then echo "a converter still runs"; exit 1; fi
if find /etc/systemd/system -name 'syslogcef*' | grep .; then echo "a service is still enabled"; exit 1; fi
echo "services stopped and disabled"
