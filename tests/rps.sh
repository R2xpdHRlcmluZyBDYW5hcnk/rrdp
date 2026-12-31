#!/bin/bash
# Isolated sysfs, including a read-only bind on the second queue to
# exercise a partial activation failure without touching any host NIC.
set -euo pipefail
source tests/route-lab.sh
sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
sed -i -e '/^\[routing\]$/a rules = []' -e 's/^cpus = .*/cpus = "4,6-7"/' \
    -e 's/^rps_adaptive = .*/rps_adaptive = false/' -e 's/^interfaces = .*/interfaces = ["eth1","eth2","late0"]/' /run/test.toml
sed 's/eth0/eth2/g' examples/one-way.toml >>/run/test.toml
q1=/sys/class/net/eth1/queues/rx-0/rps_cpus
q2=/sys/class/net/eth2/queues/rx-0/rps_cpus
late=/sys/class/net/late0/queues/rx-0/rps_cpus
function expect {
    for i in {1..100}; do
        if [[ -e $1 && $(cat "$1") =~ ^[0,]*$2$ ]]; then return; fi
        sleep .04
    done
    echo "RPS mismatch on $1, expected $2" >&2
    exit 1
}
function launch {
    taskset -c 4-7 "$bin" run /run/test.toml >/run/log 2>&1 &
    pid=$!
    for i in {1..150}; do grep -q READY /run/log && break; sleep .04; done
    grep -q READY /run/log
    kill -0 "$pid"
    if ip -details link show eth1 | grep -q xdp; then exit 1; fi
}
function stop {
    kill "-$1" "$pid"
    wait "$pid" || :
    unset pid
    "$bin" restore
    test ! -e /run/rrdp/state.json
}
trap 'if [[ -n ${pid:-} ]]; then kill "$pid" 2>/dev/null || :; fi; tail -12 /run/log || :' EXIT
echo 1 >"$q1"
echo 2 >"$q2"
saved1=$(cat "$q1")
saved2=$(cat "$q2")
taskset -c 4-7 "$bin" preview /run/test.toml
taskset -c 4-7 "$bin" probe /run/test.toml
if taskset -c 4-5 "$bin" probe /run/test.toml; then exit 1; fi
[[ $(cat "$q1") == "$saved1" && $(cat "$q2") == "$saved2" ]]
mount --bind "$q2" "$q2"
mount -o remount,bind,ro "$q2"
launch
grep -q 'RPS activation deferred: write .*eth2/queues/rx-0/rps_cpus' /run/log
expect "$q1" 1
expect "$q2" 2
umount "$q2"
expect "$q1" d0
expect "$q2" d0
ip netns exec ns1 ping -c2 -W1 203.0.113.1 >/dev/null
ip netns exec ns1 ping -6 -c2 -W1 2001:db8:3::1 >/dev/null
ip link add late0 type veth peer name other1
expect "$late" d0
prior=$(cat /sys/class/net/late0/ifindex)
ip link del late0
ip link add late0 type veth peer name other1
[[ $(cat /sys/class/net/late0/ifindex) != "$prior" ]]
expect "$late" d0
echo 4 >"$q2"
sleep .6
expect "$q2" 4
stop KILL
expect "$q1" 1
expect "$q2" 4
expect "$late" 0
sed -i 's/^cpus = .*/cpus = "auto"/' /run/test.toml
launch
expect "$q1" f0
expect "$q2" f0
expect "$late" f0
ip link del late0
stop TERM
expect "$q1" 1
expect "$q2" 4
trap - EXIT
echo 'PASS built-in RPS masks, affinity, rollback, hotplug, TCX, external changes and restore'
