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
[Multiple pipelines](../README.md#multiple-pipelines-one-input-per-output).

## Speed

Measured on an Apple M5 laptop with Python 3.14 while it was busy with other
work, so expect a quiet machine of that kind to do better and a small virtual
machine to do worse:

| Case | Lines per second |
| --- | --- |
| One file, one process | 5,700 to 7,800 |
| One file, `--multiprocess --pool-size 4` | 14,000 to 18,000 |
| One file, `--multiprocess --pool-size 8` | 24,000 |
| Four files to four outputs, four processes | 27,000 together |
| 100 growing files to one output, one process | 5,000 to 6,500 |
| 200 TCP senders to a file and a TCP destination, one process | 4,400 to 5,000 |

A line had 275 bytes on average. 5,000 lines per second are then 1.4 MB per
second, or about 120 GB a day. The records take about 2.4 times the space of
the lines, because each carries the original line in `cs1`.

Memory does not grow with the input: a process stayed below 40 MB for a file of
8 MB and for one of 66 MB. With `--multiprocess` each worker is another
process.

Measure your own machine, which also checks that no record is lost, repeated or
in the wrong output:

```bash
python tests/load/capacity.py
```

## When more arrives than it can convert

| Input | What happens |
| --- | --- |
| Files | Nothing is lost; the records come later. |
| TCP | Nothing is lost; the senders have to wait. |
| UDP | The system keeps what fits into the receive buffer and drops the rest. Three seconds with 10,000 lines per second arrived whole in one process, longer ones may not. |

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
| A line cannot be parsed | It is converted as a raw message. |
| Too many TCP connections | New ones are refused; open ones go on. |

## Limits

| Limit | Value |
| --- | --- |
| TCP connections of one process | 512, or 24 fewer than `ulimit -n` if that is less |
| TCP line | 1 MiB without a newline, then the connection is closed |
| TCP connection without data | Closed after 5 minutes |
| UDP datagram | 65,535 bytes |

Forwarding to Kafka is not part of these measurements.
