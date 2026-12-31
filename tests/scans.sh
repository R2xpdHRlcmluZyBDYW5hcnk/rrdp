#!/bin/bash
# Count the daemon's iproute2 invocations over ten idle monitor intervals.
set -euo pipefail
source tests/route-lab.sh
sed -i '/^\[routing\]$/a rules = []' /run/test.toml
sed 's/eth0/eth2/g' examples/one-way.toml >>/run/test.toml
mkdir /run/tools
REAL_IP=$(command -v ip)
export REAL_IP
cat >/run/tools/ip <<'SH'
#!/bin/sh
echo "$*" >>/run/ip.calls
exec "$REAL_IP" "$@"
SH
chmod 755 /run/tools/ip
sleep 5
PATH="/run/tools:$PATH" "$bin" run /run/test.toml >/run/log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || :; tail -6 /run/log' EXIT
function sample {
    local count
    for _ in {1..500}; do
        count=$(grep -c '^TCX tx=' /run/log || :)
        if [[ $count -eq $1 ]]; then return; fi
        sleep .01
    done
    exit 1
}
sample 2
start=$(wc -l </run/ip.calls)
sample 12
tail -n "+$((start+1))" /run/ip.calls >/run/idle.calls
echo "intervals=10 ip_calls=$(wc -l </run/idle.calls) full_scans=$(grep -cx -- '-j -d address show' /run/idle.calls || :)"
# The wrapper must work at startup and the process must stay healthy.
grep -qx -- '-j -d address show' /run/ip.calls
kill "$pid"
wait "$pid" || :
trap - EXIT
