# Streams, speed and limits

## Several inputs and several destinations

One syslogcef process reads many inputs and writes one stream of records:

| | In one process |
| --- | --- |
| Input | Any number of files, also while they grow (`--tail`), **or** one network port (`--listen`) with many senders |
| Output | One file (`-o`) and one destination (`--send`), both with every record |

```bash
syslogcef --tail /var/log/secure /var/log/messages -o all.cef --send tcp://siem:514
```

To send different inputs to different destinations, run one process for each.
They share nothing, so one that stops or waits does not hold up the others:

```bash
syslogcef --tail /var/log/secure -o secure.cef --send tcp://siem-a:514 &
syslogcef --listen udp:514 --send tcp://siem-b:514 &
```

As a service, that is one file in `/etc/syslogcef/conf.d/` for each; see
[Multiple pipelines](usage.md#multiple-pipelines-one-input-per-output).

## Speed

Measured on an Apple M5 laptop with Python 3.14 while it was busy with other
work, so expect a quiet machine of that kind to do better and a small virtual
machine to do worse. No record was lost, repeated or malformed, except where
the table says so.

From `loggen`, the load generator of syslog-ng, through syslogcef to a
syslog-ng server:

| Input | Message size | syslogcef | Messages per second | MB per second |
| --- | --- | --- | --- | --- |
| TCP, 10 senders | 300 bytes | one process | 5,500 | 1.6 |
| TCP, 10 senders | 300 bytes | 4 workers | 10,700 | 3.2 |
| TCP, 10 senders | 8,000 bytes | 4 workers | 4,200 | 34 |
| TCP, 10 senders | 60,000 bytes | one process | 1,600 | 95 |
| UDP | 300 bytes | one process | 2,000 | 0.6 |
| UDP | 300 bytes | one process | 4,100, of which 1.4% lost | 1.2 |
| UDP | 300 bytes | 4 workers | 6,000 | 1.8 |

"4 workers" is `--multiprocess --pool-size 4`. For TCP these are the highest
rates; for UDP, the rates that were sent.

From files to files:

| Case | Lines per second |
| --- | --- |
| One file, one process | 5,700 to 7,800 |
| One file, 4 workers | 14,000 to 18,000 |
| One file of 243 MB with 1.5 million lines, 8 workers | 31,600 |
| Four files to four outputs, four processes | 27,000 together |
| 100 growing files to one output, one process | 5,000 to 6,500 |

5,000 lines of 300 bytes per second are 1.5 MB per second, or 130 GB a day.
The records take two to four times the space of the lines, because each
carries the original line in `cs1`.

Memory does not grow with the input. One process stays below 40 MB. With
`--multiprocess` each worker is another process: 8 workers used 310 MB together
for the file of 243 MB. Long lines need more, as up to 16 MB of them wait for
the workers.

### Measure your own machine

```bash
python tests/load/capacity.py                      # files, tailing, TCP and UDP
tests/load/loggen.sh tcp 300 10 6000 100000        # with loggen, needs Docker
tests/load/loggen.sh udp 300 1 40000 6000 --multiprocess --pool-size 4
```

Both number every message and report whether each arrived exactly once.

## When more arrives than it can convert

| Input | What happens |
| --- | --- |
| Files | Nothing is lost; the records come later. |
| TCP | Nothing is lost; the senders have to wait. |
| UDP | The system keeps what fits into the receive buffer and drops the rest. |

For much UDP, use `--multiprocess`, split the senders over several ports with a
process for each, or use TCP. syslogcef asks for a receive buffer of 8 MiB, and
Linux grants at most `net.core.rmem_max`, often 208 KiB. To allow the full
size:

```bash
sudo sysctl -w net.core.rmem_max=8388608
```

## When something goes wrong

| Trouble | What happens |
| --- | --- |
| The destination is down or its name cannot be resolved | With `--tail` and `--listen`, syslogcef waits and tries again every 5 seconds. Meanwhile it reads no input, as described above, and writes no further records to `-o`. Any other run ends with an error after four attempts. |
| The destination restarts | syslogcef connects again. Records that the destination had received but not processed are up to the destination. |
| A record is too large for a UDP datagram | Its long values are cut, to 4,000 bytes at first. TCP carries records of any size. |
| syslogcef is stopped | Lines it has received over the network and not converted yet are lost. |
| A line cannot be parsed | It is converted as a raw message. |
| Too many TCP or TLS connections | New ones are refused; open ones go on. |

## Limits

| Limit | Value |
| --- | --- |
| TCP or TLS connections of one process | 512, or 24 fewer than `ulimit -n` if that is less |
| TCP or TLS message | 1 MiB, then the connection is closed |
| TCP or TLS connection without data | Closed after 5 minutes |
| TLS handshake | Closed after 30 seconds |
| UDP datagram | 65,535 bytes |

Forwarding to Kafka is not part of these measurements.
