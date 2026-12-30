# Run last inside route.sh's private mount and network namespaces.
sed -e '/^\[routing.pmtu\]/,/^\[routing.conntrack\]/s/^enabled = false/enabled = true/' \
    -e 's/^adjust_mss = .*/adjust_mss = { eth2 = { ipv4 = 1300, ipv6 = 1320 }, eth1 = { ipv4 = 1450, ipv6 = 1440 } }/' \
    -e 's/^local_max_mss = .*/local_max_mss = { ipv4 = 1290, ipv6 = 1310 }/' \
    /run/open.toml >/run/if.toml
"$bin" run /run/if.toml >/run/iflog 2>&1 &
pid=$!
for i in {1..200};do grep -q READY /run/iflog && break; sleep .05; done
grep READY /run/iflog || { tail /run/iflog; exit 1; }
rm -f /run/mtu.ready
ip netns exec ns2 python3 tests/pmtu.py serve &
mtu_pid=$!
for i in {1..60};do test -e /run/mtu.ready && break; sleep .05; done
test -e /run/mtu.ready
# Local maximum only affects what the host advertises.
ip netns exec ns1 python3 tests/pmtu.py 15 1340,1380
python3 tests/pmtu.py 15 1340,1380,1330,1370
ip netns exec ns1 python3 tests/pmtu.py 16 1340,1380 limited
echo 'independent interface MSS and local maximum PASS'

ip -n ns2 link add narrow type dummy
ip -n ns2 link set narrow mtu 1280 up
ip -n ns2 route add 203.0.113.18/31 dev narrow
ip -n ns2 -6 route add 2001:db8:3::18/127 dev narrow
ip netns exec ns2 sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ip netns exec ns1 python3 tests/pmtu.py ptb 19
sleep .6
grep '^PMTU ' /run/iflog | tail -1 | grep 'ptb=0$'
grep '^TCX ' /run/iflog | tail -1 | grep 'related=2'
python3 tests/pmtu.py ptb 18
sleep .6
grep '^PMTU ' /run/iflog | tail -1 | grep 'ptb=2$'
ip netns exec ns2 sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
ip -n ns2 link del narrow
for addr in 18 19;do
    ip -n ns2 addr add "203.0.113.$addr/32" dev lo
    ip -n ns2 addr add "2001:db8:3::$addr/128" dev lo nodad
done
# Flush only the lab kernel's route cache. The BPF path estimate must persist.
ip route flush cache
ip -6 route flush cache
python3 tests/pmtu.py 18 1280
ip netns exec ns1 python3 tests/pmtu.py 18 1340,1380
python3 tests/pmtu.py 19 1340,1380,1330,1370
echo 'host-only IPv4/IPv6 path learning, transit isolation PASS'
sleep 8.1
python3 tests/pmtu.py 18 1340,1380,1330,1370
echo 'dynamic host PMTU aging PASS'
kill "$mtu_pid" "$pid"
wait "$mtu_pid" || :
wait "$pid" || :
"$bin" restore
test "$(sysctl -n net.ipv4.ip_forward)" = 0
test "$(sysctl -n net.ipv6.conf.all.forwarding)" = 0
nft list chain inet host forward | grep "counter packets 0 .*drop"
