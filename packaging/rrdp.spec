Name: rrdp
Version: %{flow_version}
Release: 1
Summary: Dual-stack policy routing and CPU steering (%{cpu_level})
License: MIT
Requires: systemd
Requires: libbpf >= 1.4
Requires: glibc >= 2.34
Requires: libgcc
Requires: numactl-libs
Requires: iproute, ethtool, curl, ca-certificates, coreutils
AutoReqProv: no
%global debug_package %{nil}
%global _build_id_links none
%global __os_install_post %{nil}

%description
Linux 6.12+ router CPU steering for %{cpu_level}. Review /etc/rrdp/config.toml
before enabling the systemd service. Includes an embedded dual-licensed eBPF program.

%install
mkdir -p %{buildroot}
cp -a %{_sourcedir}/payload/. %{buildroot}/

%files
%attr(0755,root,root) /usr/sbin/rrdp
/usr/libexec/rrdp
/usr/lib/sysusers.d/rrdp.conf
/usr/share/selinux/packages/rrdp.cil
%dir %attr(0755,root,root) /etc/rrdp
%config(noreplace) %attr(0644,root,root) /etc/rrdp/config.toml
%attr(0644,root,root) /usr/lib/systemd/system/rrdp.service
%dir /usr/share/doc/rrdp
/usr/share/doc/rrdp/*

%post
/usr/libexec/rrdp/configure-service || exit 1
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
exit 0

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl stop rrdp.service
fi
if [ "$1" -eq 0 ]; then
    /usr/libexec/rrdp/configure-service --restore-rps-labels || exit 1
fi
exit 0

%postun
if [ "$1" -eq 0 ]; then
    rm -f /etc/rrdp/relay.env
    if [ -e /sys/fs/selinux/enforce ] && semodule -l | grep -qx rrdp; then semodule -r rrdp; fi
fi
if [ -d /run/systemd/system ]; then systemctl daemon-reload; fi
exit 0
