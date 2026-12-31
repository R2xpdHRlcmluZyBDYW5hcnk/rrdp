#!/bin/bash
# Real kernel notifications, no mock netlink socket. A 4 s polling interval
# deliberately exceeds the change deadline; plain polling cannot pass.
set -euo pipefail
source tests/route-lab.sh
sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
sed -i '/^\[routing\]$/a rules = []' /run/test.toml
sed -i -e 's/^interval_ms = .*/interval_ms = 4000/' \
    -e 's/^masquerade4 = true/masquerade4 = false/' \
    -e 's/^reverse_path = .*/reverse_path = "strict"/' /run/test.toml
sed 's/eth0/eth2/g' examples/one-way.toml >>/run/test.toml
ip neigh replace 10.2.0.99 dev eth2 nud permanent lladdr 02:00:00:00:00:99
ip route add table 81 203.0.113.1/32 via 10.2.0.99 dev eth2
ip netns exec ns2 python3 tests/perf.py echo &
server=$!
"$bin" run /run/test.toml >/run/log 2>&1 &
pid=$!
trap 'kill "$server" "$pid" 2>/dev/null || :; tail -10 /run/log' EXIT
for _ in {1..160}; do grep -q READY /run/log && break; sleep .05; done
grep -q READY /run/log
function expect_echo {
    ip netns exec ns1 python3 - "$1" <<'PY'
import socket, sys
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    s.bind(('10.1.0.2',37192))
    s.settimeout(.2)
    s.connect(('203.0.113.1',9231))
    for i in range(3):
        msg = bytes([i])
        s.send(msg)
        try:
            recv = s.recv(32)
        except TimeoutError:
            recv = None
        assert recv == (msg if sys.argv[1]=='yes' else None),recv
PY
}
function change {
    local count
    count=$(grep -c '^Routing snapshot refreshed' /run/log || :)
    "$@"
    for _ in {1..60}; do
        if [[ $(grep -c '^Routing snapshot refreshed' /run/log || :) -gt $count ]]; then return; fi
        sleep .02
    done
    echo "No event for $*" >&2
    exit 1
}
expect_echo yes
# Same UDP tuple and output port, new policy gateway and then a route change.
change ip rule add pref 100 lookup 81
expect_echo no
change ip route replace table 81 203.0.113.1/32 via 10.2.0.2 dev eth2
expect_echo yes
change ip rule del pref 100
# A live flow is still subject to strict source validation.
change ip route add 10.1.0.2/32 dev eth2
expect_echo no
change ip route del 10.1.0.2/32 dev eth2
expect_echo yes
change ip -6 addr add 2001:db8:88::1/128 dev eth1 nodad
change ip -6 addr del 2001:db8:88::1/128 dev eth1
change ip -6 route add 2001:db8:88::/64 dev eth2
ip -6 route add table 82 2001:db8:89::/64 dev eth2
change ip -6 rule add pref 101 lookup 82
change ip -6 rule del pref 101
kill -0 "$pid"
echo "PASS netlink changes, established UDP next hop and strict RPF"
