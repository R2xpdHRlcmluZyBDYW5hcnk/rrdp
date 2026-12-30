Name: %{component}
Version: %{component_version}
Release: 1
Summary: Optional network control protocol service for router-route
License: MIT
Requires: systemd
AutoReqProv: no
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

%description
Control protocol engine with independent and delegated socket modes.

%install
mkdir -p %{buildroot}
cp -a %{_sourcedir}/payload/. %{buildroot}/

%files
%attr(0755,root,root) /usr/sbin/%{component}
%dir /etc/%{component}
%config(noreplace) /etc/%{component}/config.json
/usr/lib/systemd/system/%{component}.service
/usr/share/%{component}

%post
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
exit 0

%postun
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
exit 0
