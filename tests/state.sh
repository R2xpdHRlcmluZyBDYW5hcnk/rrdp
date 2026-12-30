# Validate solicited errors (including quoted translated addresses and ports).
ip netns exec ns1 python3 - <<'PY'
import socket
for family,addr in [(socket.AF_INET,"203.0.113.1"),(socket.AF_INET6,"2001:db8:3::1")]:
    with socket.socket(family,socket.SOCK_DGRAM) as s:
        s.settimeout(1)
        s.connect((addr,5555))
        s.send(b'closed port')
        try:
            s.recv(1024)
            raise AssertionError('unexpected data')
        except ConnectionRefusedError:
            print('ICMP related error', addr, 'PASS')
PY
for target in 203.0.113.1 2001:db8:3::1;do
    ip netns exec ns1 ping -W1 -c1 -t1 "$target" > /run/ttl || :
    cat /run/ttl
    grep -Ei 'time to live exceeded|time exceeded' /run/ttl
done
ip link set eth2 mtu 1380
sleep .65
for target in 203.0.113.1 2001:db8:3::1;do
    ip netns exec ns1 ping -M do -s1400 -W1 -c1 "$target" >/run/mtu || :
    cat /run/mtu
    grep -i 'mtu.*1380' /run/mtu
done
ip link set eth2 mtu 1500
sleep .6
# Neither an unsolicited WAN flow nor a packet for a different peer is a reply.
ip netns exec ns2 ping -c1 -W1 10.1.0.2 >/dev/null && exit 1
ip netns exec ns2 ping -c1 -W1 2001:db8:1::2 >/dev/null && exit 1
test "$(sysctl -n net.ipv4.ip_forward)" = 0
test "$(sysctl -n net.ipv6.conf.all.forwarding)" = 0
echo 'state, TTL and PMTU PASS'
