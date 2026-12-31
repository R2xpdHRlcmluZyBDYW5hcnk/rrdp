#!/bin/bash
# Test the installer selector against a private sysfs fixture, without root.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
sh -n packaging/configure-service
sed -n '/^rps_files()/,/^}/p' packaging/configure-service |
    sed 's|/sys/class/net/|./sys/class/net/|' >"$tmp/select"
grep -Fxq '(allow rrdp_t rrdp_rps_t (file (getattr open read write)))' packaging/rrdp.cil
if grep -E '^\(allow rrdp_t sysfs_t .*write' packaging/rrdp.cil; then exit 1; fi
cd "$tmp"
cat >>select <<'SH'
realpath() {
    actual=$(command realpath "$@") || return 1
    printf '%s\n' "${actual#"$PWD"}"
}
stat() { cat ".$3"; }
rps_files
SH
for n in 0 1 2 3 5 8 17 33 65; do
    mkdir -p "case$n/sys/class/net"
    (
        cd "case$n"
        : >expected
        for name in eth0 eth1 virtual 'invalid"'; do
            nic="sys/devices/bus/net/$name"
            mkdir -p "$nic"
            ln -s "$PWD/$nic" "sys/class/net/$name"
            if [[ $name != virtual ]]; then mkdir "$nic/device"; fi
            for ((i=0; i<n; ++i)); do
                q=$nic/queues/rx-$i
                mkdir -p "$q"
                label=sysfs_t
                if [[ $name == eth1 ]]; then label=rrdp_rps_t; fi
                echo "system_u:object_r:$label:s0" >"$q/rps_cpus"
                if [[ $name == eth* ]]; then echo "/$q/rps_cpus" >>expected; fi
            done
        done
        mkdir -p sys/devices/bus/net/eth0/queues/rx-123
        echo 'system_u:object_r:custom_t:s0' >sys/devices/bus/net/eth0/queues/rx-123/rps_cpus
        sh -eu ../select | sort >actual
        sort expected | cmp - actual
    )
done
echo 'PASS physical RX queues, labels, virtual devices and path filtering'
