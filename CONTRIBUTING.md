# Contributing

Thanks for your interest in syslog2cef. Bug reports, feature requests, and
pull requests are welcome.

## Development Setup

```bash
git clone https://github.com/allamiro/syslog2cef.git
cd syslog2cef
python -m venv .venv
source .venv/bin/activate
pip install -e .[test]
```

## Running Tests

```bash
pytest
```

All tests must pass before a pull request can be merged. New behavior should
come with tests; bug fixes should include a regression test that fails
without the fix.

A pull request that only adds or edits documentation (Markdown files and
`docs/`) takes a short route: the tests that read the documents, and no
package or container builds. As soon as it touches anything else, or removes
or renames a document, every check runs.

## Where things are

A line passes through these steps, in this order:

| Step | Where | What belongs there |
|---|---|---|
| 1. Parser | `syslogcef/parsers.py` | The syslog header: time, host, program. One parser per header format, also a `--mode` name |
| 2. Fields | `syslogcef/patterns/*.json` | **Pattern files, one per product.** What its messages mean. No code |
| | `syslogcef/fields/*.json` | Names and texts used by the readers below: Cisco messages, vendor field names, common JSON names |
| | `syslogcef/cisco.py`, `firewalls.py`, `devices.py`, `windows.py`, `linux.py`, `services.py`, `embedded.py` | Readers for formats that a pattern file cannot describe |
| 3. Mapping | `syslogcef/mappings/*.json` | Which field goes to which CEF key, vendor and product |
| 4. Output | `syslogcef/cef.py`, `validation.py`, `dictionary.json` | Escaping and checking the record |

A user's own pattern and mapping files have the same format as the bundled
ones and win over them.

## Adding a device or log format

Take the first of these that is enough:

1. **A pattern file.** Copy the one in `syslogcef/patterns/` that is closest,
   or start from `examples/patterns/acme-formats.json`. Set `vendor`,
   `product`, `description`, and at least one entry in `examples` with the
   fields you expect. Nothing needs to be registered: the file is found by
   its name, and the tests run its examples.

   ```bash
   syslogcef --patterns syslogcef/patterns/acme.json --check-patterns
   pytest tests/test_bundled_patterns.py
   ```

   [docs/patterns.md](docs/patterns.md) explains every key.
2. **A name in `syslogcef/fields/`**, when a device that is already
   supported calls a field something new. `json.json` lists the names that
   JSON logs use, `devices.json` the names and CSV columns per vendor,
   `cisco.json` the text of Cisco messages by message ID.
3. **A mapping** in `syslogcef/mappings/`, when the CEF output needs custom
   strings of its own. Add its name to `syslogcef/mappings/__init__.py`.
4. **Code**, only when the header is new (`parsers.py`) or the message
   cannot be described by a pattern.

Rules for all of them:

- Text in a log may be chosen by an attacker: a login name, a URL, a user
  agent. Anchor each regex with `^`, bound each repetition (`{1,256}`
  instead of `+`), and read values only from places the device controls.
- When it is unclear which of two values the device wrote, report neither.
- Use addresses from the documentation ranges (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) and invented names
  in examples. Never commit real log data.

### Testing against logs from elsewhere

`tests/samples/` holds lines collected by other projects, with what the
converter reports for each. After an intended change, rewrite the
expectations and read the diff:

```bash
SYSLOGCEF_UPDATE_SAMPLES=1 pytest tests/test_outside_samples.py
git diff tests/samples
```

`python tests/samples/fetch.py` downloads larger public collections that
cannot be part of this repository, converts them, and reports crashes,
malformed records and slow lines. See
[tests/samples/README.md](tests/samples/README.md).

## Workflow

1. Open an issue describing the bug or proposal before starting significant
   work.
2. Create a topic branch from `main` (for example `fix/short-description` or
   `docs/short-description`). Do not commit directly to `main`.
3. Keep each branch focused on a single change.
4. Open a pull request that references the issue (for example `Fixes #12`).
   CI must pass before merge.

## Coding Guidelines

- Python 3.9+ compatible code.
- Follow the existing style: type hints, dataclasses, standard library only
  (the package intentionally has no runtime dependencies).
- Log content is untrusted input. Any value derived from a log line that is
  rendered into CEF output must go through the escaping helpers in
  `syslogcef/utils.py`.

## Reporting Security Issues

Do not open public issues for vulnerabilities — see [SECURITY.md](SECURITY.md).
