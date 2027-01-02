#!/bin/bash
# Real routing and neighbor lookups inside the private dual-stack lab.
set -euo pipefail
source tests/route-lab.sh
sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
cp /run/test.toml /run/base.toml
trap 'if [[ -n ${pid:-} ]]; then kill "$pid" 2>/dev/null || :; fi; tail -n 8 /run/log' EXIT
launch() {
    "$bin" serve /run/test.toml >/run/log 2>&1 &
    pid=$!
    for _ in {1..150}; do grep -q 'READY effective' /run/log && break; sleep .05; done
    grep -q 'READY effective' /run/log
}
# Wait for DAD on the fresh veth links before testing the first IPv6 packet.
tentative() {
    ip -6 addr show tentative
    ip -n ns1 -6 addr show tentative
    ip -n ns2 -6 addr show tentative
}
for _ in {1..100}; do [[ -z $(tentative) ]] && break; sleep .05; done
[[ -z $(tentative) ]]
# Discovery alone, without static port IDs, output names or a relay.
sed -i -e '/^managed_interfaces = /d' \
    -e '/^\[routing.outputs.uplink\]/,/^$/d' \
    -e '/^\[routing\]$/a rules = [{interface="eth1",output="direct"}]' /run/test.toml
launch
ip netns exec ns1 ping -q -e 1101 -c1 -W1 203.0.113.1
ip netns exec ns1 ping -q -6 -e 1102 -c1 -W1 2001:db8:3::1
ip netns exec ns2 ping -q -e 1103 -c1 -W1 10.1.0.2
ip route del default
ip -6 route del default
sleep .6
kill -0 "$pid"
expect_loss() {
    local result=0
    "$@" || result=$?
    test "$result" = 1
}
expect_loss ip netns exec ns1 ping -q -e 1104 -c1 -W1 203.0.113.1
expect_loss ip netns exec ns1 ping -q -6 -e 1105 -c1 -W1 2001:db8:3::1
ip route add default via 10.2.0.2
ip -6 route add default via 2001:db8:2::2
sleep .6
kill -0 "$pid"
ip netns exec ns1 ping -q -e 1106 -c1 -W1 203.0.113.1
ip netns exec ns1 ping -q -6 -e 1107 -c1 -W1 2001:db8:3::1
kill "$pid"
wait "$pid" || :
unset pid
"$bin" restore
echo 'PASS direct without fixed roles, missing defaults and recovery'

# The host FIB selects a tunnel. A named Ethernet exit must resolve its own
# gateway, for both families, and must never try to ARP for an off-link peer.
ip route add 203.0.113.1/32 dev alt0 src 10.2.0.1
ip -6 route add 2001:db8:3::1/128 dev alt0 src 2001:db8:2::1
sed '/^\[routing\]$/a rules = [{local=true,output="uplink"}]' /run/base.toml >/run/test.toml
launch
ping -q -e 1201 -c1 -W2 203.0.113.1
ping -q -6 -e 1202 -c1 -W2 2001:db8:3::1
sed -i 's/local=true,output="uplink"/local=true,output="direct"/' /run/test.toml
"$bin" reload
expect_loss ping -q -e 1203 -c1 -W1 203.0.113.1
expect_loss ping -q -6 -e 1204 -c1 -W1 2001:db8:3::1
kill -0 "$pid"
echo 'PASS local exit override, dynamic gateway and direct after reload'
