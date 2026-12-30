Name: router-route
Version: %{flow_version}
Release: 1
Summary: Dual-stack policy routing and CPU steering (%{cpu_level})
License: MIT
Requires: systemd
Requires: libbpf >= 1.4
Requires: glibc >= 2.34
Requires: libgcc
Requires: iproute, curl, coreutils
AutoReqProv: no
%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}

%description
Linux 6.12+ router CPU steering for %{cpu_level}. Review /etc/router-route/config.toml
before enabling the systemd service. Includes an embedded dual-licensed eBPF program.

%install
mkdir -p %{buildroot}
cp -a %{_sourcedir}/payload/. %{buildroot}/

%files
%attr(0755,root,root) /usr/sbin/router-route
%dir %attr(0755,root,root) /etc/router-route
%config(noreplace) %attr(0644,root,root) /etc/router-route/config.toml
%attr(0644,root,root) /usr/lib/systemd/system/router-route.service
%attr(0644,root,root) /usr/lib/systemd/system/router-route-guard@.service
%dir /usr/share/doc/router-route
/usr/share/doc/router-route/*

%post
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
exit 0

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl disable --now router-route.service
fi
exit 0

%postun
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
exit 0
