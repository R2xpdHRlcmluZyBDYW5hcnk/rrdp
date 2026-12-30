# Optional real protocol workers. RELAY4 and RELAY6 point to the test binaries.
export RELAY_IO_SOCKET=router-route.control
for i in 1 2;do
    ip -6 addr replace fe80::$i:1/64 dev eth$i nodad
    ip -n ns$i -6 addr replace fe80::$i:2/64 dev p$i nodad
done
cat >/run/relay.json <<'EOF'
{"global":{"log_level":7},"interfaces":{"lan":{"ifname":"eth1","master":false},"wan":{"ifname":"eth2","master":true}}}
EOF
"$RELAY4" -f -c /run/relay.json >/run/relay4.log 2>&1 &
r4=$!
"$RELAY6" -f -c /run/relay.json >/run/relay6.log 2>&1 &
r6=$!
sleep .8
kill -0 "$r4" "$r6"
test "$(grep -c 'I/O registered' /run/log)" -ge 11
ip netns exec ns2 python3 tests/relay.py server &
relayserver=$!
sleep .2
ip netns exec ns1 python3 tests/relay.py client
wait "$relayserver"
ip neigh replace proxy 10.1.0.2 dev eth2
ip -6 neigh replace proxy 2001:db8:1::2 dev eth2
ip -n ns2 route replace 10.1.0.2/32 dev p2
ip -n ns2 -6 route replace 2001:db8:1::2/128 dev p2
sleep .6
test "$(sysctl -n net.ipv4.conf.eth2.proxy_arp)" = 0
test "$(sysctl -n net.ipv6.conf.eth2.proxy_ndp)" = 0
for target in 10.1.0.2 2001:db8:1::2;do
    ip netns exec ns2 ping -c1 -W1 "$target" >/dev/null && exit 1
    ip -n ns2 neigh show dev p2 to "$target" | grep -F "$(cat /sys/class/net/eth2/address)"
done
echo 'control I/O and ARP/NDP PASS'
