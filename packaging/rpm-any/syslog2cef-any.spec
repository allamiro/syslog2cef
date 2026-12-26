# One RPM for all RPM distributions with Python 3.9 or later: RHEL and its
# rebuilds 8, 9 and 10, CentOS Stream, Amazon Linux 2023, Fedora, SUSE.
#
# ../rpm/syslog2cef.spec follows the Fedora guidelines and installs a Python
# module, which ties each build to the Python version of one distribution. This
# package has the standalone program instead. It has the same name and files, and
# its release sorts before those of COPR, so that either can replace the other.
#
# It must not use the scriptlet macros of the distribution it is built on, as
# they call helpers that older ones do not have. Built by build-rpm-any.sh.
Name:           syslog2cef
Version:        %{syslog2cef_version}
Release:        1.any
Summary:        Convert syslog events to ArcSight CEF
License:        MIT
URL:            https://github.com/allamiro/syslog2cef
BuildArch:      noarch

# The formats that rpm 4.14 of Enterprise Linux 8 reads.
%global _rpmformat 4
%global _binary_payload w9.gzdio
%global _source_payload w9.gzdio
# The program is a zip archive with a first line for the interpreter.
%undefine __brp_mangle_shebangs
%undefine __brp_python_bytecompile

# Enterprise Linux 8 and SUSE Linux Enterprise 15 have an older python3, and
# later versions beside it.
Requires:       (python3 >= 3.9 or python3.12 or python3.11 or python311 or python312 or python313)
Requires:       logrotate
Requires(pre):  (shadow-utils or shadow)
Provides:       syslogcef = %{version}-%{release}
Obsoletes:      syslogcef < 0.4.1-1

%description
syslog2cef converts syslog events (RFC3164, RFC5424, rsyslog, and systemd
journal exports) into ArcSight Common Event Format (CEF), with bundled
mappings for many firewalls, network devices, cloud services and
applications. This package installs the syslogcef command line tool and a
systemd service that follows a configured log file and appends CEF output.

It runs on every RPM distribution with Python 3.9 or later.

%install
src=%{syslog2cef_source}
install -D -m 0644 %{syslog2cef_zipapp} %{buildroot}%{_prefix}/lib/syslog2cef/syslogcef
install -D -m 0755 $src/packaging/rpm-any/syslogcef.sh %{buildroot}%{_bindir}/syslogcef
install -D -m 0644 $src/packaging/rpm/syslogcef.service %{buildroot}%{_prefix}/lib/systemd/system/syslogcef.service
install -D -m 0644 $src/packaging/rpm/syslogcef@.service %{buildroot}%{_prefix}/lib/systemd/system/syslogcef@.service
install -D -m 0644 $src/packaging/rpm/syslogcef.conf %{buildroot}%{_sysconfdir}/syslogcef/syslogcef.conf
install -D -m 0644 $src/packaging/rpm/syslogcef-instance.conf %{buildroot}%{_sysconfdir}/syslogcef/conf.d/example.conf.sample
install -D -m 0644 $src/packaging/rpm/syslogcef.logrotate %{buildroot}%{_sysconfdir}/logrotate.d/syslogcef
install -D -m 0644 $src/packaging/rpm/syslogcef.sysusers %{buildroot}%{_prefix}/lib/sysusers.d/syslogcef.conf
install -D -m 0644 $src/packaging/rpm/syslogcef.1 %{buildroot}%{_mandir}/man1/syslogcef.1
install -D -m 0644 $src/LICENSE %{buildroot}%{_prefix}/share/licenses/syslog2cef/LICENSE
install -D -m 0644 $src/README.md %{buildroot}%{_prefix}/share/doc/syslog2cef/README.md

%pre
getent group syslogcef >/dev/null || groupadd --system syslogcef
getent passwd syslogcef >/dev/null || useradd --system --gid syslogcef \
    --home-dir /var/log/syslogcef --no-create-home --shell /sbin/nologin \
    --comment "syslogcef syslog to CEF converter" syslogcef
exit 0

%post
[ -d /run/systemd/system ] && systemctl daemon-reload >/dev/null 2>&1
exit 0

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    # "disable" takes no patterns; the template name stands for all instances.
    systemctl --no-reload disable syslogcef.service syslogcef@.service >/dev/null 2>&1
    systemctl stop syslogcef.service 'syslogcef@*.service' >/dev/null 2>&1
fi
exit 0

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1
    [ "$1" -ge 1 ] && systemctl try-restart syslogcef.service 'syslogcef@*.service' >/dev/null 2>&1
fi
exit 0

%files
%dir %{_prefix}/lib/syslog2cef
%{_prefix}/lib/syslog2cef/syslogcef
%{_bindir}/syslogcef
%{_prefix}/lib/systemd/system/syslogcef.service
%{_prefix}/lib/systemd/system/syslogcef@.service
%{_prefix}/lib/sysusers.d/syslogcef.conf
%{_mandir}/man1/syslogcef.1*
%dir %{_prefix}/share/licenses/syslog2cef
%license %{_prefix}/share/licenses/syslog2cef/LICENSE
%dir %{_prefix}/share/doc/syslog2cef
%doc %{_prefix}/share/doc/syslog2cef/README.md
%dir %{_sysconfdir}/syslogcef
%dir %{_sysconfdir}/syslogcef/conf.d
%config(noreplace) %{_sysconfdir}/syslogcef/syslogcef.conf
%config(noreplace) %{_sysconfdir}/syslogcef/conf.d/example.conf.sample
%config(noreplace) %{_sysconfdir}/logrotate.d/syslogcef
%ghost %dir %attr(0755,root,root) /var/log/syslogcef
