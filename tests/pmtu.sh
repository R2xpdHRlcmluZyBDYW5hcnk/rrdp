# Check both ends of real TCP connections, including a silent downstream drop.
for addr in 11 12 13 14 15 16; do
    ip -n ns2 addr add "203.0.113.$addr/32" dev lo
    ip -n ns2 addr add "2001:db8:3::$addr/128" dev lo nodad
done
ip netns exec ns2 python3 tests/pmtu.py serve &
mtu_pid=$!
for i in {1..60};do test -e /run/mtu.ready && break; sleep .05; done
test -e /run/mtu.ready
ip netns exec ns1 python3 tests/pmtu.py 11 1240,1500
python3 tests/pmtu.py 12 1240,1500
ip netns exec ns1 python3 tests/pmtu.py 13 1240,1500 limited
echo 'IPv4/IPv6 MSS, host, transit, smaller peers PASS'

ip netns exec ns2 nft -f - <<'EOF'
table inet lossy {
 chain input {
    type filter hook input priority filter; policy accept;
    tcp dport 8291 meta length > 1230 drop
 }
}
EOF
ip netns exec ns1 python3 tests/pmtu.py 14 1240,1500 loss
ip netns exec ns2 nft delete table inet lossy
ip netns exec ns1 python3 tests/pmtu.py 14 1240,1500
echo 'silent loss does not alter interface limits PASS'
kill "$mtu_pid"
wait "$mtu_pid" || :
rm -f /run/mtu.ready
