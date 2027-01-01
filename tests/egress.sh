#!/bin/bash
# Private network and mount namespaces. No production interfaces or routes.
set -euo pipefail
source tests/route-lab.sh
sed -i '/^\[routing\]$/a rules = []' /run/test.toml
ip link add name mult numtxqueues 4 numrxqueues 1 type veth peer name other
ip link set mult up
ip link set other up
tc qdisc replace dev mult root handle 1: mq
tc qdisc replace dev mult parent 1:4 handle 42: fq limit 900
tc qdisc add dev mult clsact
tc qdisc replace dev eth2 root handle 8: fq limit 333
sed -i 's/^interfaces = .*/interfaces = ["eth1","eth2","mult"]/' /run/test.toml
cat >/run/cc.py <<'PY'
import socket
for family,host in [(socket.AF_INET,'127.0.0.1'), (socket.AF_INET6,'::1')]:
    with socket.socket(family) as server, socket.socket(family) as client:
        server.bind((host,0))
        server.listen()
        client.connect(server.getsockname())
        peer,_=server.accept()
        with peer:
            for sock in (client,peer):
                cc=sock.getsockopt(socket.IPPROTO_TCP,socket.TCP_CONGESTION,16)
                print(cc.split(b'\0')[0].decode())
PY
python3 /run/cc.py >/run/base
ip netns exec ns1 python3 /run/cc.py >/run/peer
function launch {
    "$bin" serve /run/test.toml >/run/log 2>&1 &
    pid=$!
    for _ in {1..150}; do grep -q 'READY effective' /run/log && break; sleep .05; done
    grep -q 'READY effective' /run/log
}
function stop {
    kill -KILL "$pid"
    wait "$pid" || :
    unset pid
    "$bin" restore
    "$bin" restore
    test ! -e /run/rrdp/state.json
}
trap 'if [[ -n ${pid:-} ]];then kill "$pid" 2>/dev/null || :;fi;tail -15 /run/log || :' EXIT
function verify {
    tc -j qdisc show dev mult > /run/observed
    python3 - "$1" <<'PY'
import sys,json
q=json.load(open('/run/observed'))
assert sum(v['kind']=='mq' and v.get('root',False) and v['handle']=='1:' for v in q)==1
assert sum(v['kind']=='clsact' for v in q)==1
leaves={v['parent']:v for v in q if v.get('parent','').startswith('1:')}
assert len(leaves)==4
assert all(leaves[f'1:{i}']['kind']==sys.argv[1] for i in range(1,4))
assert leaves['1:4']['handle']=='42:' and leaves['1:4']['options']['limit']==900
PY
    tc qdisc show dev eth2 | grep -q '^qdisc fq 8: root .*limit 333p'
}
orig=$(tc qdisc show dev mult | awk '/parent 1:1 /{print $2}')
for goal in fq fq_codel; do
    sed -i "s/^qdisc = .*/qdisc = \"$goal\"/" /run/test.toml
    launch
    verify "$goal"
    test "$(python3 /run/cc.py | grep -xc bbr)" -eq 4
    ip netns exec ns1 python3 /run/cc.py | cmp - /run/peer
    stop
    verify "$orig"
    python3 /run/cc.py | cmp - /run/base
done
sed -i 's/^tcp_congestion_control = .*/tcp_congestion_control = "system"/' /run/test.toml
launch
python3 /run/cc.py | cmp - /run/base
tc qdisc replace dev mult parent 1:1 handle 66: fq limit 777
stop
tc qdisc show dev mult | grep -q '^qdisc fq 66: parent 1:1 .*limit 777p'
echo "PASS mq leaves, custom queues, namespace isolation and crash recovery"
