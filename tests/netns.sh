#!/bin/bash
# Run only in a new mount + network namespace. No host interfaces or sysctls.
set -euo pipefail
bin=$(realpath "$1")
if [[ -z "${RF_PRIVATE:-}" ]]; then
    export RF_PRIVATE=1
    exec unshare -mn --propagation private bash "$0" "$bin"
fi
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /run
mkdir -m700 /run/rrdp
ip link add rf-a type veth peer name rf-b
ip link set rf-a up
ip link set rf-b up
ip addr add 192.0.2.2/24 dev rf-a
rustc --edition 2021 tests/support/tcx.rs -o /run/tcx
sed -e 's/^log_level = .*/log_level = "info"/' -e '/^\[irq\]/,/^\[flow\]/s/^enabled = true/enabled = false/' \
    -e 's/^interfaces = .*/interfaces = ["rf-a"]/' \
    -e 's/^mode = .*/mode = "generic"/' \
    -e 's/^interval_ms = .*/interval_ms = 100/' \
    -e '/^\[routing\]/,$s/^enabled = true/enabled = false/' \
    -e 's/^report_samples = .*/report_samples = 1/' rrdp.toml >/run/test.toml
rps=/sys/class/net/rf-a/queues/rx-0/rps_cpus
echo 1 >"$rps"
saved=$(cat "$rps")
"$bin" probe /run/test.toml
"$bin" run /run/test.toml >/run/log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || :; tail -2 /run/log' EXIT
for i in {1..100}; do
    grep -q READY /run/log && break
    sleep .05
done
grep -q READY /run/log
grep -Eq '^[0,]+$' "$rps"
if "$bin" probe /run/test.toml >/run/second 2>&1; then exit 1; fi
grep 'XDP occupied' /run/second
/run/tcx "${ROUTER_BPF_DIR:-target/ebpf}/observe.o"
sleep .4
grep -Eq 'kept: 1023,' /run/log
kill -KILL "$pid"
wait "$pid" || :
"$bin" restore
test "$saved" = "$(cat "$rps")"
"$bin" probe /run/test.toml
echo PASS
