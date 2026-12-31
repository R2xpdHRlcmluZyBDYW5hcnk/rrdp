#!/bin/bash
set -euo pipefail
source tests/route-lab.sh
cat >>/run/test.toml <<'EOF'
[[routing.rules]]
local=true
process="rr-test-comm"
protocol="udp"
source="10.2.0.1:32211"
destination="203.0.113.1:9090"
output="alt"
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

[[routing.rules]]
destination="*:7070-7071"
protocol="udp"
output="direct"
[[routing.rules]]
onlink=true
output="direct"
[[routing.rules]]
dscp=2
output="direct"
[[routing.rules]]
dscp=4
output="alt"
[[routing.rules]]
dscp=5
output="other"
[routing.outputs.other]
id=3
interface="other0"
gateway4=""
gateway6=""
masquerade4=false
masquerade6=false
[routing.outputs.alt]
id=2
interface="alt0"
gateway4=""
gateway6=""
masquerade4=false
masquerade6=false
EOF
nft -f - <<'EOF'
table inet host {
 chain forward {
    type filter hook forward priority filter; policy drop;
    counter drop
 }
}
EOF
if [[ -n "${TEST_DB:-}" ]];then
    sed -e "s|^geoip_file = .*|geoip_file = \"$TEST_DB\"|" /run/test.toml >/run/geo.toml
    printf '\n[[routing.rules]]\ngeoip="geoip:cn"\noutput="direct"\n[[routing.rules]]\ngeoip="geoip:private"\noutput="direct"\n' >>/run/geo.toml
    "$bin" plan /run/geo.toml >/run/geo.rules
    cat /run/geo.rules
    wc -c /run/geo.rules
fi
printf '\n[[routing.rules]]\nprocess="rr-test-comm"\noutput="direct"\n' >>/run/test.toml
sed -i 's/^udp_seconds = .*/udp_seconds = 2/;s/^udp_stream_after_seconds = .*/udp_stream_after_seconds = 1/' /run/test.toml
sed -e 's/eth0/eth2/g' -e '/^rules = \[$/a\    {destination="*:7072",protocol="udp",output="drop"},' examples/one-way.toml >>/run/test.toml
if [[ -n "${RELAY4:-}" ]];then sed -i '/^\[routing.relay_io\]/,$s/^enabled = false/enabled = true/' /run/test.toml;fi
sed -i 's/^adjust_mss = .*/adjust_mss = { eth2 = { ipv4 = 1200, ipv6 = 1440 } }/;s/^cache_seconds = .*/cache_seconds = 8/' /run/test.toml
sysctl -w net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
"$bin" plan /run/test.toml >/run/plan
cat /run/plan
# Explicit IPv6 gateway and interface MSS fields must coexist in the snapshot.
sed 's/^gateway6 = ""$/gateway6 = "2001:db8:2::2"/' /run/test.toml >/run/gateway.toml
"$bin" plan /run/gateway.toml >/run/gateway-plan
"$bin" guard eth2 /run/test.toml
if ip netns exec ns2 ping -c1 -W1 10.2.0.1 >/dev/null;then exit 1;fi
ip netns exec ns1 ping -c1 -W1 10.1.0.1
ping -c1 -W1 10.2.0.2
echo 'early firewall PASS'
sed -i 's/^forwarding = "dpdk"/forwarding = "kernel"/' /run/test.toml
"$bin" serve /run/test.toml >/run/log 2>&1 &
pid=$!
trap 'tail -n10 /run/relay?.log 2>/dev/null || :;kill "${r4:-0a}" "${r6:-0a}" 2>/dev/null || :;kill "$pid" 2>/dev/null || :; kill "${tun:-0a}" 2>/dev/null || :; grep -vE "^(STATS|busy|CPUs)" /run/log |tail -3;tail -6 /run/secondlog 2>/dev/null || :; for n in ns1 ns2;do ip netns pids "$n"|xargs -r kill;done' EXIT
for i in {1..200}; do
    grep -q READY /run/log && break
    kill -0 "$pid" || break
    sleep .05
done
grep READY /run/log
grep -q 'WAN guard attached' /run/log
test "$(sysctl -n net.ipv4.ip_forward)" = 0
test "$(sysctl -n net.ipv6.conf.all.forwarding)" = 0
source tests/pmtu.sh
ip netns exec ns1 ping -c1 -W1 203.0.113.1
ip netns exec ns1 ping -6 -c1 -W1 2001:db8:3::1

python3 tests/traffic.py tun &
tun=$!
ip netns exec ns2 python3 tests/traffic.py server &
server=$!
sleep .25
test -f /run/tun.ready
python3 - <<'PY'
import ctypes,socket
assert ctypes.CDLL(None).prctl(15,b"rr-test-comm",0,0,0) == 0
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.settimeout(2)
    sock.bind(("10.2.0.1",32211))
    sock.connect(("203.0.113.1",9090))
    sock.send(b'host policy')
    assert sock.recv(100)==b'host policy'
print('local process, protocol and both endpoints PASS')
PY
ip netns exec ns1 python3 tests/traffic.py client
wait "$server"
ip netns exec ns2 python3 tests/bulk.py server &
bulk=$!
sleep .2
ip netns exec ns1 python3 tests/bulk.py client
wait "$bulk"
ip netns exec ns1 ping -Q 16 -c1 -W1 10.2.0.2 >/dev/null
ip netns exec ns1 ping -Q 16 -c1 -W1 203.0.113.1 >/dev/null && exit 1
ip netns exec ns1 ping -Q 16 -6 -c1 -W1 2001:db8:3::1 >/dev/null && exit 1
cat /run/seen
grep -F '[(4, 1), (4, 17), (4, 47), (4, 253), (6, 17), (6, 47), (6, 58), (6, 253)]' /run/seen
ip netns exec ns2 python3 tests/stateful.py server &
aging=$!
ip netns exec ns1 python3 tests/stateful.py client
wait "$aging"
python3 tests/traffic.py second &
second=$!
sleep .2
ip netns exec ns1 ping -Q 20 -c1 -W1 203.0.113.1 >/dev/null && exit 1
wait "$second"
source tests/state.sh
if [[ -n "${RELAY4:-}" ]];then source tests/control.sh; fi
nft list chain inet host forward | grep "counter packets 0 .*drop"
kill "$tun"
sleep .5
grep '^TCX ' /run/log | tail -1 | awk -F '[= ]' '$3>300 && $5>200 && $7>=6 && $15==0{ok=1} END{exit !ok}'
kill -KILL "$pid"
wait "$pid" || :
if [[ -n "${RELAY4:-}" ]];then
    for worker in "$r4" "$r6";do
        for attempt in {1..50};do kill -0 "$worker" 2>/dev/null || break; sleep .04;done
        if kill -0 "$worker" 2>/dev/null || wait "$worker";then echo 'lost control channel did not stop worker for restart'; exit 1;fi
    done
    echo 'control disconnect detected PASS'
fi
"$bin" restore
"$bin" restore
! nft list tables | grep router_route
nft list chain inet host forward
for fam in -4 -6;do
    ! ip "$fam" rule |grep 12001
    ! ip "$fam" route show table all |grep 12001
done
if ip netns exec ns2 ping -c1 -W1 10.2.0.1 >/dev/null;then exit 1;fi
"$bin" unguard eth2
ip netns exec ns2 ping -c1 -W1 10.2.0.1
echo 'guard persistence and removal PASS'
# With no firewall section a WAN endpoint can initiate new sessions.
sed '/^\[routing.firewall\]/,$d' /run/test.toml >/run/open.toml
sed -i '/^\[routing.pmtu\]/,/^\[routing.conntrack\]/s/^enabled = true/enabled = false/' /run/open.toml
ip -n ns2 route replace 10.1.0.2/32 via 10.2.0.1
ip -n ns2 -6 route replace 2001:db8:1::2/128 via 2001:db8:2::1
"$bin" run /run/open.toml >/run/secondlog 2>&1 &
pid=$!
for i in {1..200};do grep -q READY /run/secondlog && break; sleep .05; done
grep READY /run/secondlog
if [[ -n "${RELAY4:-}" ]];then
    "$RELAY4" -f -c /run/relay.json >/run/retry4.log 2>&1 &
    r4=$!
    "$RELAY6" -f -c /run/relay.json >/run/retry6.log 2>&1 &
    r6=$!
    sleep .8
    test "$(grep -c 'I/O registered' /run/secondlog)" -ge 11
    echo 'control re-registration PASS'
fi
ip netns exec ns2 ping -c1 -W1 10.1.0.2
ip netns exec ns2 ping -c1 -W1 2001:db8:1::2
ip netns exec ns2 python3 tests/pmtu.py serve &
mtu_pid=$!
for i in {1..60};do test -e /run/mtu.ready && break; sleep .05; done
test -e /run/mtu.ready
ip netns exec ns1 python3 tests/pmtu.py 16 1500
kill "$mtu_pid"
wait "$mtu_pid" || :
echo 'disabled MSS adjustment PASS'
source tests/auto.sh
nft list chain inet host forward | grep "counter packets 0 .*drop"
kill "$pid"
wait "$pid" || :
"$bin" restore
source tests/interface-mss.sh
echo PASS
