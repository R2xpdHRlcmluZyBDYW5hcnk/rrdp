# Shared private mount and network namespaces for routing tests.
bin=$(realpath "$1")
if [[ -z "${ROUTE_TEST:-}" ]];then
  export ROUTE_TEST=1
  exec unshare -mn --propagation private bash "$0" "$bin"
fi
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
mkdir -p /tmp/rr-scope-$$; mount --bind /sys/fs/cgroup /tmp/rr-scope-$$
mount -t sysfs sysfs /sys
mount -t bpf bpf /sys/fs/bpf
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
ip tuntap add mode tun dev other0
ip link set other0 up
sed -e 's/^log_level = .*/log_level = "info"/' -e '/^\[irq\]/,/^\[flow\]/s/^enabled = true/enabled = false/' \
    -e 's/eth0/eth2/g;s/^interval_ms = .*/interval_ms = 200/;s/^report_samples = .*/report_samples = 1/' \
    -e 's/^update = true/update = false/;s/masquerade\(.\) = false/masquerade\1 = true/' \
    -e '/^rules = \[$/,/^\]/d' \
    router-route.toml >/run/test.toml
