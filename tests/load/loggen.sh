#!/usr/bin/env bash
# Benchmark with loggen, the load generator of syslog-ng:
#
#     loggen --> syslogcef --listen --send --> syslog-ng
#
# and count what arrives at the far end. Needs Docker only.
#
#   tests/load/loggen.sh PROTO SIZE SENDERS MESSAGES RATE [syslogcef options]
#   tests/load/loggen.sh tcp 300 10 6000 100000
#   tests/load/loggen.sh udp 300 1 40000 6000 --multiprocess --pool-size 4
#
# SIZE is in bytes; MESSAGES and RATE (per second) are for each sender.
# The exit status is 1 if a message is lost, repeated or malformed.
set -euo pipefail

if [ $# -lt 5 ]; then
    sed -n '2,/^set /{s/^# \{0,1\}//;/^set /d;p;}' "$0"
    exit 2
fi
proto=$1 size=$2 senders=$3 messages=$4 rate=$5
shift 5
total=$((senders * messages))
case $proto in tcp) kind=-S ;; udp) kind=-D ;; *) echo "PROTO must be tcp or udp" >&2; exit 2 ;; esac

root=$(cd "$(dirname "$0")/../.." && pwd)
python=${PYTHON_IMAGE:-python:3.14}
syslog_ng=${SYSLOG_NG_IMAGE:-balabit/syslog-ng:latest}
name=syslogcef-load-$$
cleanup() {
    docker rm -f "$name-sink" "$name-app" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create "$name" >/dev/null
docker run -d --name "$name-sink" --network "$name" --tmpfs /out:size=4g \
    -v "$root/tests/load/syslog-ng.conf:/etc/syslog-ng/syslog-ng.conf:ro" "$syslog_ng" -F >/dev/null
docker run -d --name "$name-app" --network "$name" -v "$root/syslogcef:/app/syslogcef:ro" \
    -e PYTHONPATH=/app -e PYTHONDONTWRITEBYTECODE=1 "$python" \
    python -m syslogcef --listen "$proto:5514" --send "tcp://$name-sink:6514" "$@" >/dev/null
sleep 4

# loggen runs in the container of the destination, which stays: the network of
# a container that ends takes unsent data with it.
docker exec -i "$name-sink" bash -s <<EOF
out=/out/records.cef
start=\$(date +%s%N) end=\$start last=-1 quiet=0
loggen --inet $kind --size $size --rate $rate --active-connections $senders --number $messages --interval 600 \\
    $name-app 5514 2>&1 | grep -i average
while [ \$quiet -lt 30 ]; do  # until nothing arrives for three seconds
    now=\$(stat -c %s \$out 2>/dev/null || echo 0)
    if [ "\$now" = "\$last" ]; then quiet=\$((quiet + 1)); else quiet=0 end=\$(date +%s%N); fi
    last=\$now
    sleep 0.1
done
records=\$(wc -l < \$out)
different=\$(grep -oE '^CEF:0.*' \$out | sed -E 's/.*seq: ([0-9]+), thread: ([0-9]+).*/\1 \2/' | sort -u | wc -l)
malformed=\$(grep -vc '^CEF:0|' \$out || true)
ms=\$(((end - start) / 1000000))
echo "end to end: \$(($total * 1000 / ms)) messages/s, \$(($total * $size / ms / 1000)) MB/s"
echo "delivered: \$records of $total records, \$different different, \$malformed malformed"
[ "\$records" = $total ] && [ "\$different" = $total ] && [ "\$malformed" = 0 ]
EOF
