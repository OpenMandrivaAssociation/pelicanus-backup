# Host backup job and operator tools.
# The host role is append-only. restic 0.20.0 writes the key and then
# the repository file. A leftover key can be removed only while that
# file is still absent and no snapshot has been stored.
# Timers are installed and not enabled.

Name:		pelicanus-backup
Version:	0.3.0
Release:	1
Summary:	Backup service for programs on this machine
License:	GPL-3.0-only
Group:		Backup
URL:		https://github.com/OpenMandrivaAssociation/pelicanus-backup
Source0:	pelicanus-backup-%{version}.tar.gz
BuildArch:	noarch
BuildRequires:	openssl
BuildRequires:	python
BuildRequires:	python%{pyver}dist(requests)
BuildRequires:	restic
BuildRequires:	synccom
Requires:	openssl
Requires:	python
Requires:	python%{pyver}dist(requests)
Requires:	restic
Requires:	synccom

%description
This package serves an encrypted backup repository to programs on this
machine. Objects are stored as files through the Synccom client. The
host service refuses to delete stored data. The operator service can
delete it.

A daily timer is installed and left disabled. Operator commands restore
one host, copy a local mirror, and apply retention. A second timer
checks that snapshots are recent, and it is left disabled too. A refresh
command copies one new login onto every backup host and leaves each
host's own directory limit in place.

%prep
%autosetup -n pelicanus-backup-%{version}

%install
	install -D -m 0755 pelicanus-sync-gateway %{buildroot}%{_libexecdir}/pelicanus-sync-gateway
	install -D -m 0644 pelicanus-sync-gateway.1 %{buildroot}%{_mandir}/man1/pelicanus-sync-gateway.1
	install -D -m 0755 sbin/pelicanus-backup %{buildroot}%{_sbindir}/pelicanus-backup
	install -D -m 0755 sbin/pelicanus-provision %{buildroot}%{_sbindir}/pelicanus-provision
	install -D -m 0755 sbin/pelicanus-restore %{buildroot}%{_sbindir}/pelicanus-restore
	install -D -m 0755 sbin/pelicanus-retain %{buildroot}%{_sbindir}/pelicanus-retain
	install -D -m 0755 sbin/pelicanus-mirror %{buildroot}%{_sbindir}/pelicanus-mirror
	install -D -m 0755 sbin/pelicanus-freshness %{buildroot}%{_sbindir}/pelicanus-freshness
	install -D -m 0755 sbin/pelicanus-refresh %{buildroot}%{_sbindir}/pelicanus-refresh
	install -D -m 0644 man/pelicanus-backup.8 %{buildroot}%{_mandir}/man8/pelicanus-backup.8
	install -D -m 0644 man/pelicanus-provision.8 %{buildroot}%{_mandir}/man8/pelicanus-provision.8
	install -D -m 0644 man/pelicanus-restore.8 %{buildroot}%{_mandir}/man8/pelicanus-restore.8
	install -D -m 0644 man/pelicanus-retain.8 %{buildroot}%{_mandir}/man8/pelicanus-retain.8
	install -D -m 0644 man/pelicanus-mirror.8 %{buildroot}%{_mandir}/man8/pelicanus-mirror.8
	install -D -m 0644 man/pelicanus-freshness.8 %{buildroot}%{_mandir}/man8/pelicanus-freshness.8
	install -D -m 0644 man/pelicanus-refresh.8 %{buildroot}%{_mandir}/man8/pelicanus-refresh.8
	install -D -m 0644 etc/backup.conf %{buildroot}%{_sysconfdir}/pelicanus-backup/backup.conf
	install -D -m 0644 etc/includes %{buildroot}%{_sysconfdir}/pelicanus-backup/includes
	install -D -m 0644 etc/databases %{buildroot}%{_sysconfdir}/pelicanus-backup/databases
	install -D -m 0644 etc/excludes %{buildroot}%{_sysconfdir}/pelicanus-backup/excludes
	install -D -m 0644 systemd/pelicanus-backup.service %{buildroot}%{_unitdir}/pelicanus-backup.service
	install -D -m 0644 systemd/pelicanus-backup.timer %{buildroot}%{_unitdir}/pelicanus-backup.timer
	install -D -m 0644 systemd/pelicanus-freshness.service %{buildroot}%{_unitdir}/pelicanus-freshness.service
	install -D -m 0644 systemd/pelicanus-freshness.timer %{buildroot}%{_unitdir}/pelicanus-freshness.timer
	install -d %{buildroot}%{python_sitelib}/pelicanus_backup
	for py in pelicanus_backup/*.py; do
		install -m 0644 "$py" %{buildroot}%{python_sitelib}/pelicanus_backup/
	done

%check
	for launcher in pelicanus-sync-gateway sbin/pelicanus-provision sbin/pelicanus-restore sbin/pelicanus-retain sbin/pelicanus-mirror sbin/pelicanus-freshness sbin/pelicanus-refresh; do
		head -1 "$launcher" | grep -qx '#!/usr/bin/python'
	done
	bash -n sbin/pelicanus-backup
	python -m unittest discover -s tests -v

%files
%license LICENSE
%{_libexecdir}/pelicanus-sync-gateway
%{_sbindir}/pelicanus-backup
%{_sbindir}/pelicanus-provision
%{_sbindir}/pelicanus-restore
%{_sbindir}/pelicanus-retain
%{_sbindir}/pelicanus-mirror
%{_sbindir}/pelicanus-freshness
%{_sbindir}/pelicanus-refresh
%{_mandir}/man1/pelicanus-sync-gateway.1*
%{_mandir}/man8/pelicanus-backup.8*
%{_mandir}/man8/pelicanus-provision.8*
%{_mandir}/man8/pelicanus-restore.8*
%{_mandir}/man8/pelicanus-retain.8*
%{_mandir}/man8/pelicanus-mirror.8*
%{_mandir}/man8/pelicanus-freshness.8*
%{_mandir}/man8/pelicanus-refresh.8*
%dir %{_sysconfdir}/pelicanus-backup
%config(noreplace) %{_sysconfdir}/pelicanus-backup/backup.conf
%config(noreplace) %{_sysconfdir}/pelicanus-backup/includes
%config(noreplace) %{_sysconfdir}/pelicanus-backup/databases
%config(noreplace) %{_sysconfdir}/pelicanus-backup/excludes
%{_unitdir}/pelicanus-backup.service
%{_unitdir}/pelicanus-backup.timer
%{_unitdir}/pelicanus-freshness.service
%{_unitdir}/pelicanus-freshness.timer
%{python_sitelib}/pelicanus_backup
