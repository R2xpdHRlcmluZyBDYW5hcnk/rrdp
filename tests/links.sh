#!/bin/bash
# Only mutate devices created in this private lab.
set -euo pipefail
source tests/route-lab.sh
ip tuntap del mode tun dev alt0
sed -i -e '/^\[irq\]/,/^\[flow\]/s/^enabled = false/enabled = true/' \
       -e 's/^mode = .*/mode = "generic"/' \
       -e 's/^interfaces = .*/interfaces = ["eth1","eth2","late0"]/' /run/test.toml
cat >>/run/test.toml <<'EOF'
[[routing.rules]]
protocol="udp"
destination="*:9090"
output="alt"
[routing.outputs.alt]
id=2
interface="alt0"
gateway4=""
gateway6=""
masquerade4=false
masquerade6=false
EOF
sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
ip netns exec ns2 nft -f - <<'EOF'
table inet verify {
 chain input {
    type filter hook input priority filter; policy accept;
    udp dport 9090 counter
 }
}
EOF
"$bin" plan /run/test.toml
"$bin" run /run/test.toml >/run/log 2>&1 &
pid=$!
trap 'kill "$pid" "${tun:-0a}" 2>/dev/null || :; grep -vE "^(STATS|PMTU|TCX tx)" /run/log|tail -24' EXIT
for i in {1..150};do grep -q READY /run/log && break; sleep .04;done
grep READY /run/log
function settle_links {
    sleep 1
    kill -0 "$pid"
}
function direct_echo {
    ip netns exec ns1 ping -c1 -W1 203.0.113.1 >/dev/null
    ip netns exec ns1 ping -c1 -W1 2001:db8:3::1 >/dev/null
}
function tunnel_check {
    for side in transit local; do
        local -a run=()
        if [[ $side == transit ]];then run=(ip netns exec ns1);fi
        "${run[@]}" python3 - "$1" <<'PY'
import socket,sys
for af,ip in [(socket.AF_INET,"203.0.113.1"),(socket.AF_INET6,"2001:db8:3::1")]:
    with socket.socket(af,socket.SOCK_DGRAM) as sock:
        sock.settimeout(.35)
        try:
            sock.connect((ip,9090))
            sock.send(b"tunnel")
            ok=sock.recv(128)==b"tunnel"
        except OSError:
            ok=False
        assert ok == (sys.argv[1]=="up"),(af,sys.argv[1],ok)
PY
    done
    ip netns exec ns2 nft list chain inet verify input |grep -q "counter packets 0 bytes 0"
    kill -0 "$pid"
}
function create_tunnel {
    ip tuntap add mode tun dev alt0
    ip link set alt0 up
    python3 tests/traffic.py tun >/run/echo.log 2>&1 &
    tun=$!
    settle_links
    grep -q "TCX attached ifindex=$(cat /sys/class/net/alt0/ifindex) port=2" /run/log
}
function delete_tunnel {
    kill "$tun"
    wait "$tun" || :
    ip tuntap del mode tun dev alt0
    settle_links
}
direct_echo
tunnel_check down
echo 'absent configured tunnel and IRQ/XDP devices at startup PASS'
create_tunnel
tunnel_check up
ip link set alt0 down
settle_links
direct_echo
tunnel_check down
ip link set alt0 up
settle_links
tunnel_check up
delete_tunnel
direct_echo
tunnel_check down
create_tunnel
tunnel_check up
echo 'configured TUN down, up, deletion and recreation without fallback PASS'
ip link add late0 type veth peer name latepeer
ip link set late0 up
ip link set latepeer up
settle_links
ip -details link show late0 | grep -q xdp
ip link del late0
settle_links
direct_echo
ip link set eth2 down
settle_links
ip netns exec ns1 ping -c1 -W1 10.1.0.1 >/dev/null
ip link set eth2 up
ip -6 addr replace 2001:db8:2::1/64 dev eth2 nodad
ip route replace default via 10.2.0.2
ip -6 route replace default via 2001:db8:2::2
settle_links
direct_echo
ip link del eth2
settle_links
ip netns exec ns1 ping -c1 -W1 10.1.0.1 >/dev/null
ip link add eth2 type veth peer p2 netns ns2
ip link set eth2 up
ip -n ns2 link set p2 up
ip addr add 10.2.0.1/24 dev eth2
ip -n ns2 addr add 10.2.0.2/24 dev p2
ip route add default via 10.2.0.2
ip -n ns2 route add default via 10.2.0.1
settle_links
ip netns exec ns1 ping -c1 -W1 203.0.113.1 >/dev/null
ip -6 addr add 2001:db8:2::1/64 dev eth2 nodad
ip -n ns2 -6 addr add 2001:db8:2::2/64 dev p2 nodad
ip -6 route add default via 2001:db8:2::2
ip -n ns2 -6 route add default via 2001:db8:2::1
settle_links
direct_echo
tunnel_check up
ip -details link show eth2 |grep -q xdp
echo 'WAN replacement, missing IPv6 address, LAN management and XDP recovery PASS'
ip link del eth1
settle_links
ping -c1 -W1 203.0.113.1 >/dev/null
ip link add eth1 type veth peer p1 netns ns1
ip link set eth1 up
ip -n ns1 link set p1 up
ip addr add 10.1.0.1/24 dev eth1
ip -6 addr add 2001:db8:1::1/64 dev eth1 nodad
ip -n ns1 addr add 10.1.0.2/24 dev p1
ip -n ns1 -6 addr add 2001:db8:1::2/64 dev p1 nodad
ip -n ns1 route add default via 10.1.0.1
ip -n ns1 -6 route add default via 2001:db8:1::1
settle_links
direct_echo
ip -details link show eth1 |grep -q xdp
echo 'LAN replacement, same router process PASS'
delete_tunnel
kill "$pid"
wait "$pid" || :
"$bin" restore
