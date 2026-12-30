#!/bin/bash
set -euo pipefail
bin=$(realpath "$1")
if [[ -z "${ROUTE_TEST:-}" ]];then
  export ROUTE_TEST=1
  exec unshare -mn --propagation private bash "$0" "$bin"
fi
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
mkdir -p /tmp/rr-scope-$$; mount --bind /sys/fs/cgroup /tmp/rr-scope-$$
mount -t sysfs sysfs /sys
mount --move /tmp/rr-scope-$$ /sys/fs/cgroup; rmdir /tmp/rr-scope-$$
mount -t tmpfs tmpfs /run
mkdir -m700 /run/router-route
ip link set lo up
for i in 1 2; do
    ip netns add ns$i
    ip link add eth$i type veth peer p$i netns ns$i
    ip link set eth$i up
    ip -n ns$i link set p$i up
    ip -n ns$i link set lo up
    ip addr add 10.$i.0.1/24 dev eth$i
    ip -6 addr add 2001:db8:$i::1/64 dev eth$i nodad
    ip -n ns$i addr add 10.$i.0.2/24 dev p$i
    ip -n ns$i -6 addr add 2001:db8:$i::2/64 dev p$i nodad
    ip -n ns$i route add default via 10.$i.0.1
    ip -n ns$i -6 route add default via 2001:db8:$i::1
done
ip -n ns2 addr add 203.0.113.1/32 dev lo
ip -n ns2 addr add 2001:db8:3::1/128 dev lo nodad
ip route add default via 10.2.0.2
ip -6 route add default via 2001:db8:2::2
ip tuntap add mode tun dev alt0
ip link set alt0 up
sed -e '/^\[irq\]/,/^\[flow\]/s/^enabled = true/enabled = false/' \
    -e 's/eth0/eth2/g;s/^interval_ms = .*/interval_ms = 200/;s/^report_samples = .*/report_samples = 1/' \
    -e 's/^direct = .*/direct = []/;s/^update = true/update = false/;s/masquerade\(.\) = false/masquerade\1 = true/' \
    -e 's/^dscp = .*/dscp = [{value=2,output="uplink"},{value=4,output="alt"}]/; /^rules = /d' \
    -e 's/^exclude_ports = .*/exclude_ports = [{direction="dst",protocol="udp",ports="7070-7071"}]/' \
    router-route.toml >/run/test.toml
cat >>/run/test.toml <<'EOF'
[[routing.rules]]
source="10.1.0.2:31000-31001"
destination="203.0.113.1:9090"
protocol="udp"
output="alt"
[[routing.rules]]
source="[2001:db8:1::/64]:31001"
destination="[2001:db8:3::1]:9090"
output="alt"
[[routing.rules]]
destination="*:9090"
output="uplink"

[routing.outputs.alt]
id=2
interface="alt0"
table=12001
gateway4=""
gateway6=""
masquerade4=false
masquerade6=false
EOF
nft -f - <<'EOF'
table inet host {
 chain forward {
    type filter hook forward priority filter; policy drop;
    udp dport 7072 counter drop
    counter accept
 }
}
EOF
if [[ -n "${TEST_DB:-}" ]];then
    sed -e "s|^geoip_file = .*|geoip_file = \"$TEST_DB\"|" -e 's/^direct = .*/direct = ["geoip:private","geoip:cn"]/' /run/test.toml >/run/geo.toml
    "$bin" plan /run/geo.toml >/run/geo.rules
    nft -c -f /run/geo.rules
    wc -c /run/geo.rules
fi
sed -i 's/^exclude_processes = .*/exclude_processes = ["rr-test-comm"]/' /run/test.toml
"$bin" plan /run/test.toml >/run/plan
nft -c -f /run/plan
"$bin" run /run/test.toml >/run/log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || :; kill "${tun:-0a}" 2>/dev/null || :; grep -vE "^(STATS|busy|CPUs)" /run/log |tail -8; for n in ns1 ns2;do ip netns pids "$n"|xargs -r kill;done' EXIT
for i in {1..200}; do
    grep -q READY /run/log && break
    kill -0 "$pid" || break
    sleep .05
done
grep READY /run/log
ip netns exec ns1 ping -c1 -W1 203.0.113.1
ip netns exec ns1 ping -6 -c1 -W1 2001:db8:3::1

python3 tests/traffic.py tun &
tun=$!
ip netns exec ns2 python3 tests/traffic.py server &
server=$!
sleep .25
test -f /run/tun.ready
ip netns exec ns1 python3 tests/traffic.py client
wait "$server"
ip netns exec ns1 ping -Q 16 -c1 -W1 10.2.0.2 >/dev/null
ip netns exec ns1 ping -Q 16 -c1 -W1 203.0.113.1 >/dev/null && exit 1
ip netns exec ns1 ping -Q 16 -6 -c1 -W1 2001:db8:3::1 >/dev/null && exit 1
cat /run/seen
grep -F '[(4, 1), (4, 17), (4, 47), (4, 253), (6, 17), (6, 47), (6, 58), (6, 253)]' /run/seen
nft list chain inet host forward|grep 'counter packets 6 .*drop'
nft list chain inet router_route choose > /run/choose
grep -E 'sport 31000-31001.*dport 9090.*counter packets 1 ' /run/choose
grep -E '(sport 31001.*dport 9090|@th,0,32 0x79192382).*counter packets 1 ' /run/choose
grep -E 'dport 9090.*counter packets 0 ' /run/choose
kill "$tun"
sleep .5
grep '^TCX ' /run/log | tail -1 | awk -F '[= ]' '$3>300 && $5>200 && $7>0 && $9==0{ok=1} END{exit !ok}'
kill "$pid"
wait "$pid" || :
"$bin" restore
"$bin" restore
! nft list tables | grep router_route
nft list chain inet host forward
for fam in -4 -6;do
    ! ip "$fam" rule |grep 12001
    ! ip "$fam" route show table all |grep 12001
done
echo PASS
