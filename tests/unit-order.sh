#!/bin/bash
# Stop, restart and activation must be independent in both package families.
set -euo pipefail
cd "$(dirname "$0")/.."
bash tests/rps-policy.sh
# XDP capability discovery uses generic netlink even in SKB mode.
grep -Fxq '(allow rrdp_t self (netlink_generic_socket (create bind read write getattr setopt)))' packaging/rrdp.cil
# GeoIP downloads use the system CA bundle and resolver in the service domain.
diff -u - <(grep -E '^\(allow rrdp_t (cert_t|net_conf_t|tls_privkey_t) ' packaging/rrdp.cil | LC_ALL=C sort) <<'EOF'
(allow rrdp_t cert_t (dir (search)))
(allow rrdp_t cert_t (file (getattr open read)))
(allow rrdp_t net_conf_t (file (getattr open read)))
EOF
grep -q '^Depends: .*ca-certificates' package.sh
grep -q '^Requires: .*ca-certificates' packaging/rrdp.spec
grep -qx 'UnsetEnvironment=JOURNAL_STREAM' rrdp.service
grep -qx 'MemoryMax=50%' rrdp.service
grep -qx 'MemoryHigh=45%' rrdp.service
grep -qx 'MemorySwapMax=0' rrdp.service
units=(rrdp.service examples/relay-io.conf examples/relay-io-v6.conf)
for name in ipv4-relay ipv6-relay; do
    units+=("components/$name/$name.service")
done
awk '
    /^[[:space:]]*[#;]/ {next}
    /^[[:space:]]*PartOf[[:space:]]*=/ ||
    (/^[[:space:]]*(BindsTo|Requires|Requisite|Wants|Upholds|Conflicts|PropagatesStopTo|StopPropagatedFrom|PropagatesReloadTo|ReloadPropagatedFrom|WantedBy|RequiredBy)[[:space:]]*=/ &&
     /(router-route|rrdp|ipv[46]-relay)\.service/) {
        print FILENAME ":" FNR ": unexpected dependency: " $0 > "/dev/stderr"
        bad=1
    }
    END {exit bad}
' "${units[@]}"
for f in examples/relay-io{,-v6}.conf; do
    grep -qx 'After=rrdp.service' "$f"
    if grep -q '^ExecStartPre=.*exit 1' "$f"; then echo "bounded broker wait in $f" >&2; exit 1; fi
done
grep -qx 'Before=network-pre.target' rrdp.service
grep -qx 'Type=notify' rrdp.service
grep -qx 'ExecStart=/usr/sbin/rrdp serve /etc/rrdp/config.toml' rrdp.service
