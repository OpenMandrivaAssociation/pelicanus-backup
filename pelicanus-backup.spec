# Loopback restic server in front of synccom.
# The host role is append-only. restic 0.20.0 writes the key and then
# the repository file. A leftover key can be removed only while that
# file is still absent and no snapshot has been stored.

Name:		pelicanus-backup
Version:	0.1.0
Release:	1
Summary:	Backup service for programs on this machine
License:	GPL-3.0-only
Group:		Backup
URL:		https://github.com/OpenMandrivaAssociation/pelicanus-backup
Source0:	pelicanus-backup-%{version}.tar.gz
BuildArch:	noarch
BuildRequires:	python
BuildRequires:	python%{pyver}dist(requests)
BuildRequires:	restic
BuildRequires:	synccom
Requires:	python
Requires:	python%{pyver}dist(requests)
Requires:	restic
Requires:	synccom

%description
This package serves an encrypted backup repository to programs on this
machine. Objects are stored as files through the Synccom client. The
host service refuses to delete stored data. The operator service can
delete it.

%prep
%autosetup -n pelicanus-backup-%{version}

%install
	install -D -m 0755 pelicanus-sync-gateway %{buildroot}%{_libexecdir}/pelicanus-sync-gateway
	install -D -m 0644 pelicanus-sync-gateway.1 %{buildroot}%{_mandir}/man1/pelicanus-sync-gateway.1
	install -d %{buildroot}%{python_sitelib}/pelicanus_backup
	install -m 0644 pelicanus_backup/__init__.py %{buildroot}%{python_sitelib}/pelicanus_backup/__init__.py
	install -m 0644 pelicanus_backup/adapter.py %{buildroot}%{python_sitelib}/pelicanus_backup/adapter.py
	install -m 0644 pelicanus_backup/gateway.py %{buildroot}%{python_sitelib}/pelicanus_backup/gateway.py
	install -m 0644 pelicanus_backup/role.py %{buildroot}%{python_sitelib}/pelicanus_backup/role.py

%check
	head -1 pelicanus-sync-gateway | grep -qx '#!/usr/bin/python'
	python -m unittest discover -s tests -v

%files
%license LICENSE
%{_libexecdir}/pelicanus-sync-gateway
%{_mandir}/man1/pelicanus-sync-gateway.1*
%{python_sitelib}/pelicanus_backup
