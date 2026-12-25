# Samples from other projects

Log lines that other open source projects collected from devices, used by
`tests/test_outside_samples.py`. Each line of a `.jsonl` file holds the
`device` as its source names it, the `line`, and `expect`, what syslogcef
reports for it.

| File | Source | Commit | License |
|---|---|---|---|
| `sc4s.jsonl` | [Splunk Connect for Syslog](https://github.com/splunk/splunk-connect-for-syslog), the tests | `b3463744a1f996fcfbdbaf20ee19f35240127fa9` | [Apache 2.0](licenses/sc4s.txt) |
| `crowdsec-hub.jsonl` | [CrowdSec Hub](https://github.com/crowdsecurity/hub), the parser tests | `80f270b473ac02a8e1e96e021a44fa4aa8cb33a2` | [MIT](licenses/crowdsec-hub.txt) |
| `azure-sentinel.jsonl` | [Microsoft Sentinel](https://github.com/Azure/Azure-Sentinel), `Sample Data` | `f17acc7236b1b417ba159059b3a5312c84171309` | [MIT](licenses/azure-sentinel.txt) |
| `logstash-patterns-core.jsonl` | [Logstash patterns](https://github.com/logstash-plugins/logstash-patterns-core), the tests | `74a4098582d3331a2b9b18c04d2446f2c0efb648` | [Apache 2.0](licenses/logstash-patterns-core.txt) |

Changes made to them: a selection of a few lines per device; template
variables of the SC4S tests replaced by fixed values (host `testhost`,
time 24 December 2026); lines that seemed to name a real organization, host
or person left out.

`expect` is a record of what the converter does, not of what is right. It
makes a change visible in review. A line whose `expect` misses a value that
the line states is a gap worth a pull request.

## Larger collections

`fetch.py` downloads three collections that are not copied here because of
their licenses, at fixed commits, and converts them. It needs `git` and
network access, and is not part of the test suite.

| Name | Source | License |
|---|---|---|
| `loghub` | [LogHub](https://github.com/logpai/loghub) | its own, for research and academic work |
| `fail2ban` | [Fail2Ban](https://github.com/fail2ban/fail2ban), the filter tests | GPL 2.0 or later |
| `elastic` | [Elastic integrations](https://github.com/elastic/integrations), the pipeline tests | Elastic License 2.0 |

```bash
python tests/samples/fetch.py                  # all, into build/
python tests/samples/fetch.py --only elastic   # with a comparison of addresses
```

The Elastic tests say which source and destination each line holds, so the
script prints how many of them syslogcef reports. "Different" includes
deliberate choices: for `Built outbound` messages of Cisco firewalls, for
example, `src` is the side that opened the connection.

## Adding lines

Add only lines whose license permits it, with the source, commit and
license in the table above. Never add logs from a system you use.
