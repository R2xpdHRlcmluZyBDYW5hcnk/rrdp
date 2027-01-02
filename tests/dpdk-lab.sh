#!/bin/bash
# Entire topology is private. No kernel forwarding, XDP, production devices or bindings.
set -euo pipefail
bin=$(realpath -e "$1")
mode=$2
if [[ -z ${RR_LAB_ENTERED:-} ]];then
    export RR_LAB_ENTERED=1
    exec unshare -mn --propagation private bash "$0" "$bin" "$mode"
fi
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
mkdir -p /tmp/rrdp-scope-$$;mount --bind /sys/fs/cgroup /tmp/rrdp-scope-$$
mount -t sysfs sysfs /sys
mount -t bpf bpf /sys/fs/bpf
mount --move /tmp/rrdp-scope-$$ /sys/fs/cgroup;rmdir /tmp/rrdp-scope-$$
mount -t tmpfs tmpfs /run
mkdir -m700 /run/rrdp
if [[ $mode == ebpf ]];then mkdir -m700 /run/router-route;fi
ip link set lo up
sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
ulimit -n 16000
trap 'jobs -pr >/run/pids; while read -r pid;do kill "$pid" 2>/dev/null || :;done </run/pids; tail -n14 /run/log >&2 || :' EXIT
sed -e 's/^log_level = .*/log_level = "info"/' -e 's/^interval_ms = .*/interval_ms = 200/' \
 -e 's/^report_samples = .*/report_samples = 5/' -e 's/eth0/eth2/g' \
 -e '/^\[irq\]/,/^\[routing\]/s/^enabled = true/enabled = false/' \
 -e 's/^auto_interfaces = true/auto_interfaces = false/;s/^update = true/update = false/' \
 -e '/^rules = \[$/,/^\]/d' rrdp.toml >/run/test.toml
cat >>/run/test.toml <<'EOF'
[[routing.rules]]
protocol="udp"
destination="*:9231"
output="direct"
[[routing.rules]]
protocol="udp"
destination="*:9232"
output="block"
[[routing.rules]]
dscp=4
output="gaming"
[[routing.rules]]
destination="*:9234"
output="primary"
[routing.outputs.primary]
id=2
interface="proxy0"
gateway4=""
gateway6=""
masquerade4=false
masquerade6=false
[routing.outputs.gaming]
id=3
interface="gaming0"
gateway4=""
gateway6=""
masquerade4=false
masquerade6=false
EOF
sed 's/eth0/eth2/g' examples/one-way.toml >>/run/test.toml
if [[ ${CHECK_PORT_IDS:-0} == 1 ]]; then
    # Both TAPs have arbitrary nonzero IDs. No port has a reserved direction.
    sed -i 's/^id = 1$/id = 29/' /run/test.toml
    cat >>/run/test.toml <<'EOF'
[routing.outputs.edge]
id=17
interface="eth1"
gateway4=""
gateway6=""
masquerade4=false
masquerade6=false
EOF
fi
if [[ -n ${POLICY:-} ]];then
    test -s "$POLICY" && test -s "$GEO_DB"
    sed -e 's/"lan1"/"eth1"/g;s/"wan"/"eth2"/g' \
        -e 's/^log_level = .*/log_level = "info"/;s/^interval_ms = .*/interval_ms = 200/;s/^report_samples = .*/report_samples = 5/' \
        -e '/^\[irq\]/,/^\[flow\]/s/^enabled = true/enabled = false/' \
        -e '/^\[routing.relay_io\]/,/^\[/s/^enabled = true/enabled = false/' \
        -e 's/^auto_interfaces = true/auto_interfaces = false/;s/^update = true/update = false/' \
        -e "s|^geoip_file = .*|geoip_file = \"$GEO_DB\"|" "$POLICY" >/run/test.toml
    python3 - "$POLICY" <<'PYTHON'
import sys,tomllib
a=tomllib.load(open(sys.argv[1],"rb"))["routing"]
b=tomllib.load(open("/run/test.toml","rb"))["routing"]
for rule in a["rules"]+a["firewall"]["rules"]:
    if "interface" in rule:
        rule["interface"]={"wan":"eth2","lan1":"eth1"}.get(rule["interface"],rule["interface"])
assert a["rules"]==b["rules"] and a["firewall"]==b["firewall"]
assert a["default_output"]==b["default_output"]
print("Policy and firewall match",len(a["rules"]),len(a["firewall"]["rules"]),file=sys.stderr)
PYTHON
fi
sed -i '/^forwarding = /d' /run/test.toml
if [[ $mode == dpdk ]]; then sed -i '1i forwarding = "dpdk"' /run/test.toml; fi
if [[ ${CHECK_RELAYS:-0} == 1 ]];then
    : "${RELAY4:?set RELAY4}" "${RELAY6:?set RELAY6}"
    # The control test uses the lab's addresses and private socket name.
    [[ -z ${POLICY:-} ]]
    sed -i '/^\[routing.relay_io\]/,/^\[/s/^enabled = false/enabled = true/' /run/test.toml
fi
if [[ ${NAT:-0} == 1 ]];then
    sed -i '/^\[routing.outputs.uplink\]/,/^\[/s/^masquerade\([46]\) = false/masquerade\1 = true/;s/nat_port_min = 61000/nat_port_min = 40000/' /run/test.toml
fi
if [[ ${CHECK_WAIT_PORTS:-0} == 1 ]]; then
    [[ $mode == dpdk && ${CHECK_BOOT:-0} == 1 && ${CHECK_PARTIAL:-0} == 0 && ${CHECK_RELAYS:-0} == 1 ]]
    # Both relays start with neither the named interfaces nor the broker.
    export RELAY_IO_SOCKET=rrdp.control
    echo '{"interfaces":{"lan":{"ifname":"eth1"},"wan":{"ifname":"eth2","master":true}}}' >/run/early.json
    "$RELAY4" -f -c /run/early.json >/run/early4.log 2>&1 &
    early4=$!
    "$RELAY6" -f -c /run/early.json >/run/early6.log 2>&1 &
    early6=$!
    sleep 3
    kill -0 "$early4"
    kill -0 "$early6"
fi
for tun in proxy0 gaming0; do ip tuntap add mode tun dev "$tun";ip link set "$tun" up;done
for i in 1 2; do
    w=eth$i
    [[ $mode == dpdk && ${CHECK_BOOT:-0} != 1 ]] && w=wire$i
    ip netns add ns$i
    ip link add "$w" address 02:00:00:00:0$i:01 type veth peer name p$i address 02:00:00:00:0$i:02 netns ns$i
    if [[ $mode == dpdk && ${CHECK_BOOT:-0} != 1 ]];then
        sysctl -qw net.ipv6.conf."$w".disable_ipv6=1
        tc qdisc add dev "$w" clsact
        tc filter add dev "$w" ingress matchall action drop
    fi
    if [[ ${CHECK_BOOT:-0} == 1 ]];then
        [[ $mode == dpdk ]]
        ip link set "$w" address 02:00:00:00:0$i:05
    else
        ip link set "$w" up
    fi
    ip -n ns$i link set lo up
    ip -n ns$i link set p$i up
    ethtool -K "$w" tx off tso off gso off gro off >/dev/null
    ip netns exec ns$i ethtool -K p$i tx off tso off gso off gro off >/dev/null
    ip -n ns$i addr add 10.$i.0.2/24 dev p$i
    ip -n ns$i -6 addr add 2001:db8:$i::2/64 dev p$i nodad
    ip -n ns$i route add default via 10.$i.0.1
    ip -n ns$i -6 route add default via 2001:db8:$i::1
    ip -n ns$i neigh replace 10.$i.0.1 lladdr 02:00:00:00:0$i:01 nud permanent dev p$i
    ip -n ns$i -6 neigh replace 2001:db8:$i::1 lladdr 02:00:00:00:0$i:01 nud permanent dev p$i
done
ip -n ns2 addr add 203.0.113.1/32 dev lo
ip -n ns2 -6 addr add 2001:db8:3::1/128 dev lo nodad
if [[ $mode == dpdk ]]; then
    cat >/run/ports.toml <<'EOF'
backend="af_packet"
tap=["eth1","eth2"]
wire=["wire1","wire2"]
mac=["02:00:00:00:01:01","02:00:00:00:02:01"]
EOF
    if [[ ${CHECK_BOOT:-0} == 1 ]];then
        echo 'prepare_pci=["veth","veth"]' >> /run/ports.toml
        # A busy second device must leave the first device untouched.
        ip link set eth2 up
        if timeout 8 "$bin" serve /run/test.toml >/run/busy.log 2>&1;then exit 1;fi
        grep -Eq 'active eth2|in-use port eth2' /run/busy.log
        test -d /sys/class/net/eth1 && test ! -e /sys/class/net/wire1
        ip link set eth2 down
        if [[ ${CHECK_PARTIAL:-0} == 1 ]];then
            # Simulate interruption after a rename and before filter installation.
            ip link set eth2 name wire2
            tc qdisc add dev wire2 clsact
        fi
    fi
    if [[ ${CHECK_WAIT_PORTS:-0} == 1 ]]; then
        ip link set eth2 name delayed2
        export NOTIFY_SOCKET=/run/lab-notify
        python3 - <<'PY' &
import os, socket
with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
    s.bind(os.environ["NOTIFY_SOCKET"])
    s.settimeout(7)
    count = 0
    while True:
        msg = s.recv(512)
        if msg.startswith(b'READY=1'):
            assert count >= 13
            break
        assert msg.startswith(b'EXTEND_TIMEOUT_USEC=30000000')
        count += 1
PY
        notify=$!
        for i in {1..60};do [[ -S $NOTIFY_SOCKET ]] && break; sleep .05;done
    fi
    taskset -c "${POOL:-4-7}" "$bin" serve /run/test.toml >/run/log 2>&1 &
    rpid=$!
    if [[ ${CHECK_WAIT_PORTS:-0} == 1 ]];then
        unset NOTIFY_SOCKET
        sleep 27
        kill -0 "$rpid"
        test -e /sys/class/net/eth1
        test ! -e /sys/class/net/wire1
        ip link set delayed2 name eth2
        wait "$notify"
        echo 'Delayed port, untouched peer and extended systemd startup PASS'
    fi
    for i in {1..180};do grep -q 'DPDK ports ready' /run/log && break;kill -0 "$rpid";sleep .05;done
    grep -q 'DPDK ports ready' /run/log
    if [[ -z ${POLICY:-} ]]; then
        awk '/Interface guard attached/{guard=NR} /DPDK ports ready/{exit !(guard && guard<NR)}' /run/log
        test -e /sys/fs/bpf/rrdp-65746832-in
        test -e /sys/fs/bpf/rrdp-65746832-out
    fi
else
    [[ $mode == ebpf ]]
fi
if [[ ${CHECK_NM:-0} == 1 ]];then
    source tests/boot-nm.sh
fi
configure_lab_ports() {
    for i in 1 2;do
        ip link set eth$i up
        ip addr replace 10.$i.0.1/24 dev eth$i
        ip -6 addr replace 2001:db8:$i::1/64 dev eth$i nodad
        ip neigh replace 10.$i.0.2 lladdr 02:00:00:00:0$i:02 nud permanent dev eth$i
        ip -6 neigh replace 2001:db8:$i::2 lladdr 02:00:00:00:0$i:02 nud permanent dev eth$i
    done
    ip route replace default via 10.2.0.2
    ip -6 route replace default via 2001:db8:2::2
}
configure_lab_ports
if [[ $mode == ebpf ]];then
    action=run
    if [[ ${CHECK_RELOAD:-0} == 1 ]]; then action=serve; fi
    taskset -c "${POOL:-4-7}" "$bin" "$action" /run/test.toml >/run/log 2>&1 &
    rpid=$!
fi
for i in {1..200}; do grep -q READY /run/log && break;kill -0 "$rpid";sleep .05;done
grep -q READY /run/log
sleep 1
if [[ ${CHECK_QUEUES:-0} == 1 ]]; then
    [[ $mode == dpdk ]]
    python3 - "$rpid" <<'PY'
from pathlib import Path
import os, re, sys
log = Path("/run/log").read_text()
pool = sorted(os.sched_getaffinity(int(sys.argv[1])))
requested = min(len(pool),64)
queues = int(os.environ.get("EXPECT_QUEUES",requested))
assert 1 <= queues <= requested
count = queues if queues > 1 else min(len(pool),2)
limits = (Path("/proc",sys.argv[1],"limits")).read_text()
soft, hard = map(int,re.search(r"Max address space\s+(\d+)\s+(\d+)",limits).groups())
ram = int(Path("/proc/meminfo").read_text().split("MemTotal:")[1].split()[0])*1024
assert 0 < soft == hard <= ram//2
assert f"rrdp memory limit={soft} bytes" in log
assert f"DPDK requested queues={len(pool)} " in log
assert f"READY DPDK backend=AfPacket workers={count} queues={queues}" in log
assert len(re.findall(rf"^DPDK port [0-9]+ .* queues={queues}/{queues}$", log, re.M)) == 4
tasks = Path("/proc", sys.argv[1], "task")
workers = [int(t.name) for t in tasks.iterdir() if (t/"comm").read_text().startswith("rr-dpdk")]
assert len(workers) == count
if queues > 1:
    assert sorted(sorted(os.sched_getaffinity(t)) for t in workers) == [[c] for c in pool[:count]]
    assert all(os.getpriority(os.PRIO_PROCESS, t) == os.getpriority(os.PRIO_PROCESS, int(sys.argv[1])) for t in workers)
PY
fi
if [[ ${CHECK_IDLE:-0} == 1 ]]; then
    grep -Eq '^DPDK idle wake_fds=[1-9]' /run/log
    python3 - "$rpid" <<'PY'
import os, sys, time
from pathlib import Path
task = Path("/proc", sys.argv[1], "task")
def ticks():
    return {p.name: sum(map(int, (p/"stat").read_text().split()[13:15]))
            for p in task.iterdir() if (p/"comm").read_text().startswith("rr-dpdk")}
start = ticks()
t = time.monotonic()
time.sleep(3)
elapsed = time.monotonic() - t
stop = ticks()
assert start and start.keys() == stop.keys()
for worker, begin in start.items():
    cpu = (stop[worker] - begin) * 100 / os.sysconf("SC_CLK_TCK") / elapsed
    print(f"idle worker CPU={cpu:.2f}%", file=sys.stderr)
    assert cpu < 10, "idle worker is spinning"
PY
fi
ip netns exec ns1 ping -W2 -c1 10.2.0.2 >&2
ip netns exec ns1 ping -6 -W2 -c1 2001:db8:2::2 >&2
if [[ ${CHECK_RELOAD:-0} == 1 ]]; then python3 tests/reload.py "$bin" "$rpid" "$mode" >&2; fi
if [[ ${CHECK_POLICY:-0} == 1 ]]; then python3 tests/dpdk-policy.py >&2;fi
if [[ ${CHECK_RELAYS:-0} == 1 ]]; then
    source tests/control.sh >&2
    kill -0 "$r4" "$r6"
fi
if [[ ${IPERF:-0} == 1 ]];then
    for direction in upload download;do
        args=()
        if [[ $direction == download ]];then args+=(-R);fi
        if [[ ${RATE_TEST:-0} == 1 ]];then
            # iperf3 applies -b per stream. Four streams model 60/1000 Mbps.
            if [[ $direction == upload ]];then args+=(-b 15M);else args+=(-b 250M);fi
        fi
        ip netns exec ns2 taskset -c "${SERVER_CPU:-12}" iperf3 -s -1 -B 10.2.0.2 >/run/server.log 2>&1 &
        spid=$!
        sleep .3
        ip netns exec ns1 taskset -c "${CLIENT_CPU:-10}" iperf3 -J -c 10.2.0.2 -P 4 -t 8 -O 1 "${args[@]}" >/run/result.json || { cat /run/result.json >&2;exit 1; }
        wait "$spid"
        python3 - "$mode" "$direction" <<'PY'
import json,sys
end=json.load(open("/run/result.json"))["end"]
r=end["sum_received"]
assert r["bytes"]>0 and len(end["streams"])==4
print(sys.argv[1],sys.argv[2],r["bytes"],r["seconds"],r["bits_per_second"]/1e6,end["sum_sent"]["retransmits"],sep=",")
PY
    done
fi
if [[ -n ${BENCH:-} ]];then
    ip netns exec ns2 taskset -c "${SERVER_CPU:-12}" "$BENCH" server &
    sleep .3
    ip netns exec ns1 taskset -c "${CLIENT_CPU:-10}" "$BENCH" "$mode"
fi
sleep 1.2
kill -0 "$rpid"
if [[ $mode == dpdk ]]; then
    kill -TERM "$rpid"
    wait "$rpid"
fi
