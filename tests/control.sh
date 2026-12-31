# Optional real protocol workers. RELAY4 and RELAY6 point to the test binaries.
export RELAY_IO_SOCKET=rrdp.control
for i in 1 2;do
    ip -6 addr replace fe80::$i:1/64 dev eth$i nodad
    ip -n ns$i -6 addr replace fe80::$i:2/64 dev p$i nodad
done
cat >/run/relay.json <<'EOF'
{"global":{"log_level":7},"interfaces":{"lan":{"ifname":"eth1","master":false},"wan":{"ifname":"eth2","master":true}}}
EOF
if [[ ${CHECK_RELAY_LIFETIME:-0} == 1 ]];then
    # rrdp is already forwarding with the listener enabled and no clients.
    # Each process exits independently. Test reachability during every gap.
    check_router() {
        kill -0 "$rpid"
        ip netns exec ns1 ping -q -c1 -W2 10.2.0.2 >/dev/null
        ip netns exec ns1 ping -6 -q -c1 -W2 2001:db8:2::2 >/dev/null
    }
    check_router
    for v in 4 6;do
        if [[ $v == 4 ]]; then relay=$RELAY4; expected=3;else relay=$RELAY6;expected=8;fi
        before=$(grep -c 'I/O registered' /run/log || :)
        "$relay" -f -c /run/relay.json >"/run/solo$v.log" 2>&1 &
        solo=$!
        for i in {1..80};do
            kill -0 "$solo"
            [[ $(grep -c 'I/O registered' /run/log || :) -ge $((before + expected)) ]] && break
            sleep .05
        done
        test "$(grep -c 'I/O registered' /run/log)" -eq "$((before+expected))"
        check_router
        kill -KILL "$solo"
        wait "$solo" 2>/dev/null || :
        check_router
    done
    echo 'dual-stack forwarding without relays and after individual relay loss PASS'
fi
registrations=$(grep -c 'I/O registered' /run/log || :)
"$RELAY4" -f -c /run/relay.json >/run/relay4.log 2>&1 &
r4=$!
"$RELAY6" -f -c /run/relay.json >/run/relay6.log 2>&1 &
r6=$!
sleep .8
kill -0 "$r4" "$r6"
test "$(grep -c 'I/O registered' /run/log)" -ge "$((registrations + 11))"
if [[ ${CHECK_REJOIN:-0} == 1 ]]; then
    # Exercise a broker outage with both relay processes still running.
    # Kernel mode also reproduces a link-up while the listener is absent.
    kill -TERM "$rpid"
    wait "$rpid" || test "$?" = 143
    if [[ $mode == dpdk ]]; then
        for i in {1..100}; do [[ ! -e /sys/class/net/eth2 ]] && break; sleep .05; done
        test ! -e /sys/class/net/eth2
    else
        for i in 1 2; do ip link set eth$i down; ip link set eth$i up; done
    fi
    sleep 2.5
    kill -0 "$r4"
    kill -0 "$r6"
    taskset -c "${POOL:-4-7}" "$bin" serve /run/test.toml >/run/log 2>&1 &
    rpid=$!
    for i in {1..180}; do
        for pid in "$rpid" "$r4" "$r6"; do kill -0 "$pid"; done
        if [[ $mode == dpdk ]]; then grep -q 'DPDK ports ready' /run/log && break
        else grep -q READY /run/log && break; fi
        sleep .05
    done
    configure_lab_ports
    for i in 1 2; do ip -6 addr replace fe80::$i:1/64 dev eth$i nodad; done
    registered_channels() {
        ss -xapH | awk -v id="pid=$rpid," 'index($0,id) && $1=="u_seq" && /ESTAB/ {n++}END{print n+0}'
    }
    for i in {1..140}; do
        for pid in "$rpid" "$r4" "$r6"; do kill -0 "$pid"; done
        [[ $(registered_channels) == 11 ]] && break
        sleep .05
    done
    [[ $(registered_channels) == 11 ]]
    echo 'Both relays rejoined with 11 channels after rrdp restart PASS'
fi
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
