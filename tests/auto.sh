# Add L3 interfaces after the service has already attached. The veth
# slave remains a bridge port, not an independently routed interface.
ip netns add ns3
ip link add br-test type bridge
ip link set br-test up
ip link add edge type veth peer name p3 netns ns3
ip link set edge master br-test
ip link set edge up
ip addr add 10.3.0.1/24 dev br-test
ip -6 addr add 2001:db8:4::1/64 dev br-test nodad
ip -n ns3 link set lo up
ip -n ns3 link set p3 up
ip -n ns3 addr add 10.3.0.2/24 dev p3
ip -n ns3 -6 addr add 2001:db8:4::2/64 dev p3 nodad
ip -n ns3 route add default via 10.3.0.1
ip -n ns3 -6 route add default via 2001:db8:4::1
ip -n ns3 addr add 198.51.100.11/32 dev lo
ip route add table 81 198.51.100.11/32 via 10.3.0.2 dev br-test
ip rule add pref 101 lookup 81
sleep .9
grep -F "ifindex=$(cat /sys/class/net/br-test/ifindex) " /run/secondlog
if grep -F "ifindex=$(cat /sys/class/net/edge/ifindex) " /run/secondlog;then exit 1;fi
ip netns exec ns3 ping -W1 -c1 203.0.113.1
ip netns exec ns3 ping -W1 -c1 2001:db8:3::1
ip netns exec ns3 ping -W1 -c1 10.1.0.2
ip netns exec ns1 ping -W1 -c1 198.51.100.11
ip netns exec ns1 ping -W1 -c1 2001:db8:4::2
ping -W1 -c1 10.3.0.2
python3 tests/virtual.py &
mesh=$!
for i in {1..100}; do test -e /run/mesh.ready && break; sleep .03;done
ip link set mesh0 up
ip addr add 10.5.0.1/32 dev mesh0
ip route add table 81 198.51.100.45/32 dev mesh0 src 10.5.0.1
sleep .95
grep -F "ifindex=$(cat /sys/class/net/mesh0/ifindex) " /run/secondlog
for ns in ns1 ns3 local;do
    cmd=()
    if [[ "$ns" != local ]];then cmd=(ip netns exec "$ns");fi
    "${cmd[@]}" python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.settimeout(1)
    sock.connect(("198.51.100.45",8192))
    sock.send(b'mesh echo')
    assert sock.recv(128)==b'mesh echo'
PY
done
wait "$mesh"
ip rule del pref 101
ip link del br-test
ip link del edge
ip netns del ns3
sleep .55
kill -0 "$pid"
ip netns exec ns1 ping -W1 -c1 203.0.113.1
echo 'dynamic bridge, policy table and symmetric return PASS'
