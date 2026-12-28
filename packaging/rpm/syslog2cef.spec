Name:           syslog2cef
Version:        0.13.0
Release:        1%{?dist}
Summary:        Convert syslog events to ArcSight CEF

License:        MIT
URL:            https://github.com/allamiro/syslog2cef
# Source0 is the sdist published on PyPI, which is what a release build and
# a Fedora review use. When rpkg preprocesses this spec (the COPR project
# builds every push to main that way), the macro on the next line generates
# the same tarball from git instead, so the build does not depend on the
# version being on PyPI yet. It packages the tag of this version, or the
# pushed commit while there is no tag yet. To plain rpmbuild the line is just
# a comment. See packaging/rpm/rpkg.macros.
# {{{ syslog2cef_git_sdist }}}
Source0:        %{pypi_source syslog2cef}
Source1:        syslogcef.service
Source2:        syslogcef.conf
Source3:        syslogcef.1
Source4:        syslogcef@.service
Source5:        syslogcef-instance.conf
Source6:        syslogcef.logrotate
Source7:        syslogcef.sysusers

# EPEL 9's default Python (3.9) ships setuptools 53, too old for PEP 621
# metadata, so build against the python3.11 stack there.
%if 0%{?el9}
%global python3_pkgversion 3.11
%endif

# Renamed from syslogcef in 0.4.1 to match the project and PyPI name.
# The command, config paths and unit names are unchanged, so an existing
# install upgrades in place.
Provides:       syslogcef = %{version}-%{release}
Obsoletes:      syslogcef < 0.4.1-1

BuildArch:      noarch
BuildRequires:  python%{python3_pkgversion}-devel
BuildRequires:  pyproject-rpm-macros
BuildRequires:  systemd-rpm-macros
# For the tests of the packaging scripts.
BuildRequires:  git-core
# The package ships /etc/logrotate.d/syslogcef.
Requires:       logrotate

%description
syslog2cef converts syslog events (RFC3164, RFC5424, rsyslog, and systemd
journal exports) into ArcSight Common Event Format (CEF), with bundled
vendor mappings for Cisco ASA/IOS, F5, Linux, and VMware sources. This
package installs the syslogcef command line tool and a systemd service
that follows a configured log file and appends CEF output.

%prep
%autosetup -n syslog2cef-%{version}

%generate_buildrequires
%pyproject_buildrequires -x test

%build
%pyproject_wheel

%install
%pyproject_install
%pyproject_save_files syslogcef

install -D -m 0644 %{SOURCE1} %{buildroot}%{_unitdir}/syslogcef.service
install -D -m 0644 %{SOURCE2} %{buildroot}%{_sysconfdir}/syslogcef/syslogcef.conf
install -D -m 0644 %{SOURCE3} %{buildroot}%{_mandir}/man1/syslogcef.1
install -D -m 0644 %{SOURCE4} %{buildroot}%{_unitdir}/syslogcef@.service
install -D -m 0644 %{SOURCE5} %{buildroot}%{_sysconfdir}/syslogcef/conf.d/example.conf.sample
install -D -m 0644 %{SOURCE6} %{buildroot}%{_sysconfdir}/logrotate.d/syslogcef
install -D -m 0644 %{SOURCE7} %{buildroot}%{_sysusersdir}/syslogcef.conf

%check
%pyproject_check_import syslogcef
%pytest

# Fedora 42+ creates sysusers.d users natively and the compat macro expands
# to nothing there, which would leave an empty %%pre.
%if ! (0%{?fedora} >= 42)
%pre
%sysusers_create_compat %{SOURCE7}
%endif

%post
%systemd_post syslogcef.service
%systemd_post syslogcef@.service

%preun
%systemd_preun syslogcef.service
%systemd_preun syslogcef@.service

%postun
%systemd_postun_with_restart syslogcef.service
%systemd_postun_with_restart syslogcef@.service

%files -f %{pyproject_files}
%license LICENSE
%doc README.md
%{_bindir}/syslogcef
%{_mandir}/man1/syslogcef.1*
%{_unitdir}/syslogcef.service
%{_unitdir}/syslogcef@.service
%dir %{_sysconfdir}/syslogcef
%dir %{_sysconfdir}/syslogcef/conf.d
%config(noreplace) %{_sysconfdir}/syslogcef/syslogcef.conf
%config(noreplace) %{_sysconfdir}/syslogcef/conf.d/example.conf.sample
%config(noreplace) %{_sysconfdir}/logrotate.d/syslogcef
%{_sysusersdir}/syslogcef.conf
# Created and chowned at service start by LogsDirectory=; owned here so
# the logrotate snippet's directory belongs to the package.
%ghost %dir %attr(0755,root,root) %{_localstatedir}/log/syslogcef

%changelog
* Mon Dec 28 2026 Tamir Suliman <allamiro@gmail.com> - 0.13.0-1
- Receive and forward syslog over TLS (--listen tls:PORT, --send tls://HOST:PORT)
- Read TCP messages that state their length (RFC 5425, RFC 6587)
- Start the service as a network receiver when INPUT_FILE is empty

* Sat Dec 26 2026 Tamir Suliman <allamiro@gmail.com> - 0.12.0-1
- Add --allow-from, which limits who may send to a network receiver, and warn
  when a receiver accepts messages from everyone

* Sat Dec 26 2026 Tamir Suliman <allamiro@gmail.com> - 0.11.0-1
- Read logins to MySQL, MariaDB, Microsoft SQL Server and MongoDB
- Give every VMware vCenter event its own event class ID and user
- Pattern files for more products. Their events have a new vendor, product
  and event class ID: see the upgrade notes in CHANGELOG.md

* Sat Dec 26 2026 Tamir Suliman <allamiro@gmail.com> - 0.10.0-1
- Security: a crafted Pulse Secure login name no longer names another user
- Pattern files for about 40 more products. Their events have a new vendor,
  product and event class ID: see the upgrade notes in CHANGELOG.md
- Report the user who acted in more messages

* Sat Dec 26 2026 Tamir Suliman <allamiro@gmail.com> - 0.9.3-1
- Security: a request body can no longer choose the source of a JSON record
- Report hosts that Cisco firewalls write by name, IPv4 addresses written as
  IPv6, and Azure virtual network flow logs

* Fri Dec 25 2026 Tamir Suliman <allamiro@gmail.com> - 0.9.2-1
- Security: a web client can no longer choose the source of its log line
- Security: one long line can no longer keep a receiver busy
- Read the source of Falco, SentinelOne, Symantec Endpoint Security (cloud),
  FortiManager, Exchange, PingFederate and Aruba CX events, and of more others

* Fri Dec 25 2026 Tamir Suliman <allamiro@gmail.com> - 0.9.1-1
- A JSON message with a broken character no longer stops the program
- A login name in brackets no longer poses as a device
- Read more products and messages

* Fri Dec 25 2026 Tamir Suliman <allamiro@gmail.com> - 0.9.0-1
- Read Azure Firewall, Cortex XDR, CrowdStrike, CyberArk, Istio, Kubernetes,
  PingDirectory, Proofpoint, Trellix, Vectra and Veeam events
- Report the source of more WatchGuard, FortiGate, Sophos, ASA and SRX events
- Write a pipe in an extension value as it is; add --syslog-header
- Keep receiving and forwarding under load and network trouble

* Fri Dec 25 2026 Tamir Suliman <allamiro@gmail.com> - 0.8.1-1
- Security: recognize a device only by how its message starts

* Fri Dec 25 2026 Tamir Suliman <allamiro@gmail.com> - 0.8.0-1
- Recognize Palo Alto, Juniper SRX, pfSense, Check Point, SonicWall,
  WatchGuard, Meraki, Cisco ISE, NetScaler, MikroTik, Symantec and Windows
- Pattern files read JSON, CSV and key=value messages without a regex
- Linux, FortiGate and Sophos messages report addresses, users and verdicts
- Read headers whose host, program or time was lost

* Fri Dec 25 2026 Tamir Suliman <allamiro@gmail.com> - 0.7.0-1
- Security: a long unbroken token no longer takes quadratic time to scan
- Cisco ASA, FTD and IOS messages report addresses, ports and verdict
- Recognize every Cisco header layout
- New --mcp option

* Sun Nov 22 2026 Tamir Suliman <allamiro@gmail.com> - 0.6.1-1
- Stop --tail/--listen --multiprocess cleanly on Ctrl-C
- Log impossible timestamps in auto-detection at debug level
- Drop the tag separator space from rsyslog JSON messages

* Sat Nov 21 2026 Tamir Suliman <allamiro@gmail.com> - 0.6.0-1
- Cisco ASA, IOS and F5 report the device hostname as dvchost
- A line a forced --mode rejects is converted as a raw-message event
  instead of stopping the stream

* Sat Nov 21 2026 Tamir Suliman <allamiro@gmail.com> - 0.5.0-1
- Pattern files: captured fields reach mappings, msg patterns with an app
  filter, %%{NAME} shorthands, per-pattern mappings and examples
- New --explain, --stats and --check-patterns options
- Fixes from a review of tailing, network input, parsing, validation and
  release packaging

* Sat Nov 21 2026 Tamir Suliman <allamiro@gmail.com> - 0.4.2-1
- Skip tests that need a git checkout when %%check runs from the sdist,
  which stopped the 0.4.1 RPM build

* Sat Nov 21 2026 Tamir Suliman <allamiro@gmail.com> - 0.4.1-1
- Rename the package from syslogcef to syslog2cef to match the project,
  repository and PyPI distribution; Provides/Obsoletes keep upgrades in place
- The syslogcef command, config paths, unit names and system user are unchanged

* Sat Nov 21 2026 Tamir Suliman <allamiro@gmail.com> - 0.4.0-1
- Carry the raw line in the Cisco ASA cs1 and drop custom-field labels
  whose value is empty
- Date yearless timestamps to their most recent past occurrence instead
  of the nearest one, which could be next year
- Build the COPR SRPM from the git checkout instead of PyPI

* Wed Aug 12 2026 Tamir Suliman <allamiro@gmail.com> - 0.3.3-1
- Stop a cached hostless adaptive layout from suppressing hosts on later
  lines; keep IPv6 hosts intact and retain ts_orig
- Treat parsed syslog envelope metadata as authoritative over same-named
  message key=value pairs
- Match field names case-insensitively; support escaped quotes and
  comma-delimited key=value pairs
- Validate programmatic mappings and reject malformed templates at load

* Wed Aug 12 2026 Tamir Suliman <allamiro@gmail.com> - 0.3.2-1
- Map the syslog host to shost (source) instead of dhost (destination)
- Order header parsers before kv so RFC3164 lines with key=value
  message bodies (containerd, dockerd) parse correctly

* Tue Aug 11 2026 Tamir Suliman <allamiro@gmail.com> - 0.3.1-1
- Scope continuation context per input file; inherit continuations
  under a forced --mode; emit dvcpid only for numeric pids

* Tue Aug 11 2026 Tamir Suliman <allamiro@gmail.com> - 0.3.0-1
- Parse macOS install.log compact UTC offsets (+02); split app[pid]
  tags in journald formats; adaptive parser learns program tags
- Continuation lines inherit host/app/pid/timestamp from the
  preceding event; emit rt= event time and dvcpid= in CEF output

* Tue Aug 11 2026 Tamir Suliman <allamiro@gmail.com> - 0.2.1-1
- Fix zipapp package-data loading (dictionary.json path, Python 3.9
  zipimport anchor); add a zipimport regression test

* Tue Aug 11 2026 Tamir Suliman <allamiro@gmail.com> - 0.2.0-1
- Add the CEF field dictionary: 176 keys with producer/consumer scopes
  and 56 source-field aliases applied during normalization
- Default mapping carries the raw line via cs1/cs1Label instead of the
  consumer-only rawEvent key; validation warns on consumer-side keys

* Tue Aug 11 2026 Tamir Suliman <allamiro@gmail.com> - 0.1.6-1
- Fix eleven parser/renderer robustness bugs found by fuzzing: JSON
  dialect routing, kv/rsyslog timestamp aliases, severity resolution
  crashes, Feb 29 handling, tz offsets, non-string JSON scalars
- Add ClusterFuzzLite PR fuzzing, structure-aware harness, seed corpus

* Tue Aug 11 2026 Tamir Suliman <allamiro@gmail.com> - 0.1.5-1
- strftime-templated output paths (hourly/daily files, validated codes)
- syslogcef@.service template unit with per-pipeline conf.d files
- Logrotate snippet for flat CEF archives
- Empty OUTPUT_FILE means stdout; unsplit ${OUTPUT_FILE} in units
- User-defined parsers: --patterns pattern files and register_parser()
- Run the full test suite during the RPM build checks

* Tue Aug 11 2026 Tamir Suliman <allamiro@gmail.com> - 0.1.4-1
- Cap TCP listener buffers; drop flooding connections
- Surface asynchronous Kafka delivery failures; fix EPS edge cases
- Stricter CEF validation: IPv4-only fields, oldFile keys, real
  timestamp parsing
- Correct man page and unit privilege documentation

* Tue Aug 11 2026 Tamir Suliman <allamiro@gmail.com> - 0.1.3-1
- Receive syslog over the network (--listen udp/tcp)
- Forward CEF to a SIEM (--send udp/tcp, optional kafka) with --eps
- Validate CEF extensions against the ArcSight dictionary
- Comprehensive man page; unit gains CAP_NET_BIND_SERVICE

* Tue Aug 11 2026 Tamir Suliman <allamiro@gmail.com> - 0.1.2-1
- Parse RFC3164 timestamps with a year (real Cisco ASA/FTD format)
- Parse hosts with trailing or standalone colons
- Extract Cisco event codes anywhere in the message and derive severity
- Preserve PRI in the raw fallback parser

* Mon Aug 10 2026 Tamir Suliman <allamiro@gmail.com> - 0.1.1-1
- Add syslogcef(1) man page
- Restore Python 3.9 compatibility (remove dataclass slots)
- Build against the python3.11 stack on EPEL 9

* Mon Aug 10 2026 Tamir Suliman <allamiro@gmail.com> - 0.1.0-1
- Initial RPM release with systemd service and configuration file
