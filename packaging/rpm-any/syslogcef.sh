#!/bin/sh
# Run syslogcef with the first Python of the system that is 3.9 or later.
for python in python3 python3.14 python3.13 python3.12 python3.11 python3.10 python3.9; do
    if [ -x "/usr/bin/$python" ] && "/usr/bin/$python" -S -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>/dev/null; then
        exec "/usr/bin/$python" -s /usr/lib/syslog2cef/syslogcef "$@"
    fi
done
echo "syslogcef: needs Python 3.9 or later in /usr/bin, for example the package python3.11" >&2
exit 1
