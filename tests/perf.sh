#!/bin/bash
# Run from the repo root. All traffic and RPS changes stay on private veths.
set -euo pipefail
if [[ -z "${ROUTE_TEST:-}" ]]; then
    PERF_NEW=$(realpath -e "$2")
    export PERF_NEW
fi
source tests/route-lab.sh
old=$bin
rounds=${ROUNDS:-4}
seconds=${TCP_SECONDS:-2}
streams=${STREAMS:-1}
[[ $rounds =~ ^[1-9][0-9]*$ && $seconds =~ ^[1-9][0-9]*$ && -x $PERF_NEW ]]
[[ $streams == 1 || $streams == 1000 ]]
sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
sed -i -e '/^\[routing\]$/a rules = []' -e 's/^cpus = .*/cpus = "4-7"/' \
    -e 's/^mode = .*/mode = "generic"/' -e 's/^rps_adaptive = .*/rps_adaptive = false/' \
    -e 's/^idle_ms = .*/idle_ms = 300000/' -e 's/^masquerade4 = true/masquerade4 = false/' /run/test.toml
sed 's/eth0/eth2/g' examples/one-way.toml >>/run/test.toml
sed '/^\[flow\]/,/^\[routing\]/s/^enabled = true/enabled = false/' /run/test.toml >/run/off.toml
sed 's/^mode = "generic"/mode = "rps"/' /run/test.toml >/run/rps.toml
# Legacy parsers reject unknown flow keys, even outside RPS mode.
for mode in off test rps; do
    sed '/^rps_adaptive =/d; /^rps_cooldown_ms =/d' "/run/$mode.toml" >"/run/old-$mode.toml"
done
if [[ ${RPS_ADAPTIVE:-0} == 1 ]]; then
    sed -i 's/^rps_adaptive = false/rps_adaptive = true/' /run/rps.toml
fi
ip netns exec ns2 taskset -c 12 python3 tests/perf.py echo &
echo_pid=$!
function cleanup {
    local child
    jobs -pr >/run/perf.jobs
    while read -r child; do
        kill "$child" 2>/dev/null || :
    done </run/perf.jobs
    if [[ -f /run/rr.log ]]; then tail -6 /run/rr.log >&2; fi
}
trap cleanup EXIT
sleep 5 # let IPv6 address discovery and unsolicited multicast reports settle
if [[ $streams == 1000 ]]; then
    ((seconds >= 5))
    echo 'round,version,mode,tcp_gbps,retransmits,streams,established,min_bytes,median_bytes'
else
    echo 'round,version,mode,tcp_gbps,retransmits,udp_p50_us,udp_p99_us,tcx_ns,xdp_ns'
fi
batch=0
function many_streams {
    # One control socket per iperf3 instance. Use fresh ports for each
    # batch to avoid collisions with TIME_WAIT in a previous run.
    local base=$((10000+10*batch)) j child
    local -a children=()
    batch=$((batch+1))
    for j in {0..9}; do
        ip netns exec ns2 taskset -c 20,22,24,26,28,30 iperf3 -s -1 -B 203.0.113.1 -p "$((base+j))" >/run/server"$j" 2>&1 &
        children+=("$!")
    done
    sleep .25
    for j in {0..9}; do
        ip netns exec ns1 taskset -c 8,10,12,14,16,18 iperf3 -c 203.0.113.1 -p "$((base+j))" \
            -P 100 -w 64K -O 2 -t "$seconds" -J >/run/client"$j" 2>/run/error"$j" &
        children+=("$!")
    done
    sleep 4
    ip netns exec ns1 ss -4Hnt state established dst 203.0.113.1 >/run/established
    cp /run/rr.log /run/active.log
    for child in "${children[@]}"; do wait "$child"; done
    python3 tests/perf.py streams "$round" "$label" "$mode" "$base"
}
function run_sample {
    local label=$1 mode=$2 exe=$old cfg=/run/off.toml mask=00
    if [[ $label == new ]]; then exe=$PERF_NEW; fi
    if [[ $mode == generic ]]; then cfg=/run/test.toml; fi
    if [[ $mode == rps ]]; then
        # The baseline may predate built-in RPS. Both runs must reach the same mask.
        if [[ $label == new || ${RPS_ADAPTIVE:-0} == 1 ]]; then cfg=/run/rps.toml; else mask=f0; fi
    fi
    if [[ $label == old ]]; then cfg=/run/old-${cfg##*/}; fi
    for dev in eth1 eth2; do
        file=/sys/class/net/$dev/queues/rx-0/rps_cpus
        echo "$mask" >"$file"
        [[ $(cat "$file") =~ ^0*$mask$ ]]
    done
    "$exe" run "$cfg" >/run/rr.log 2>&1 &
    pid=$!
    for i in {1..120}; do grep -q READY /run/rr.log && break; sleep .04; done
    grep -q READY /run/rr.log
    for dev in eth1 eth2; do
        grep -Fq "TCX attached ifindex=$(cat /sys/class/net/$dev/ifindex) " /run/rr.log
        if [[ $mode == rps ]]; then
            [[ $(cat /sys/class/net/$dev/queues/rx-0/rps_cpus) =~ ^0*f0$ ]]
        fi
        if [[ $mode == generic ]]; then
            ip -details link show "$dev" | grep -q xdpgeneric
        elif ip -details link show "$dev" | grep -q xdp; then
            exit 1
        fi
    done
    ip netns exec ns1 ping -c1 -W1 203.0.113.1 >/dev/null
    if [[ $streams == 1000 ]]; then
        many_streams
    else
        ip netns exec ns1 taskset -c 10 python3 tests/perf.py latency >/run/latency
        ip netns exec ns2 taskset -c 12 iperf3 -s -1 -B 203.0.113.1 >/run/server 2>&1 &
        spid=$!
        sleep .15
        ip netns exec ns1 taskset -c 10 iperf3 -c 203.0.113.1 -O 1 -t "$seconds" -J >/run/client
        wait "$spid"
        unset spid
        taskset -c 4 python3 tests/perf.py measure "$pid" "$round" "$label" "$mode"
    fi
    kill "$pid"
    wait "$pid" || :
    unset pid
    "$exe" restore
    for dev in eth1 eth2; do
        [[ $(cat /sys/class/net/$dev/queues/rx-0/rps_cpus) =~ ^0*$mask$ ]]
    done
}
for ((round=1;round<=rounds;round++)); do
    order=(old new)
    if ((round % 2 == 0)); then order=(new old); fi
    for mode in ${MODES:-generic off rps}; do
        [[ $mode =~ ^(generic|off|rps)$ ]]
        for label in "${order[@]}"; do run_sample "$label" "$mode"; done
    done
done
kill "$echo_pid"
wait "$echo_pid" || :
trap - EXIT
