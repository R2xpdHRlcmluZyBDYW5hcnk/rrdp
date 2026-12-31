#!/bin/bash
# Bind synthetic counters only inside route-lab's private mount namespace.
set -euo pipefail
source tests/route-lab.sh
sed -i -e '/^\[routing\]$/a rules = []' -e 's/^cpus = .*/cpus = "4-7"/' \
    -e 's/^mode = .*/mode = "rps"/' -e 's/^interfaces = .*/interfaces = ["eth1","eth2"]/' \
    -e 's/^rps_adaptive = .*/rps_adaptive = true/' -e 's/^rps_cooldown_ms = .*/rps_cooldown_ms = 1200/' /run/test.toml
sed 's/eth0/eth2/g' examples/one-way.toml >>/run/test.toml
mkdir /run/cpu
cp /sys/devices/system/cpu/{online,possible,present} /run/cpu/
for c in {4..7}; do
    mkdir "/run/cpu/cpu$c"
    echo 1024 >"/run/cpu/cpu$c/cpu_capacity"
done
mount --bind /run/cpu /sys/devices/system/cpu
touch /run/stat
mount --bind /run/stat /proc/stat
python3 - <<'PY' &
import os, time
fd = os.open('/run/stat', os.O_WRONLY)
busy, idle = [0]*8, [0]*8
while True:
    rows = []
    for i in range(8):
        load = 90 if i == 4 and os.path.exists('/run/hot') else 10
        busy[i] += load
        idle[i] += 100-load
        rows.append(f'cpu{i} {busy[i]:016d} 0 0 {idle[i]:016d} 0 0 0 0\n')
    os.pwrite(fd, ''.join(rows).encode(), 0)
    time.sleep(.03)
PY
writer=$!
trap 'kill "$writer" || :; if [[ -n ${pid:-} ]]; then kill "$pid" || :; fi; tail -12 /run/log || :' EXIT
for i in {1..100}; do [[ -s /run/stat ]] && break; sleep .03; done
grep -q '^cpu7 ' /proc/stat
q1=/sys/class/net/eth1/queues/rx-0/rps_cpus
q2=/sys/class/net/eth2/queues/rx-0/rps_cpus
function expect {
    for i in {1..120}; do
        if [[ $(cat "$q1") =~ ^[0,]*$1$ && $(cat "$q2") =~ ^[0,]*$2$ ]]; then return; fi
        sleep .04
    done
    echo "expected $1 $2, got $(cat "$q1") $(cat "$q2")" >&2
    exit 1
}
function logged {
    for i in {1..120}; do grep -q "$1" /run/log && return; sleep .04; done
    exit 1
}
function launch {
    taskset -c 4-7 "$bin" run /run/test.toml >/run/log 2>&1 &
    pid=$!
    logged READY
}
echo 1 >"$q1"
echo 2 >"$q2"
launch
expect f0 f0
mount --bind "$q2" "$q2"
mount -o remount,bind,ro "$q2"
touch /run/hot
logged 'RPS remap deferred: write .*eth2/'
expect f0 f0
umount "$q2"
expect e0 e0
rm /run/hot
sleep .7
expect e0 e0
expect f0 f0
kill -KILL "$pid"
wait "$pid" || :
unset pid
# Simulate interruption between the first and second writes.
python3 - <<'PY'
import json, pathlib
path = pathlib.Path('/run/router-route/state.json')
state = json.loads(path.read_text())
assert int(state['rps_target'], 16) == 240 and not state.get('rps_next')
state['rps_next'] = '000000e0'
path.write_text(json.dumps(state))
PY
echo e0 >"$q1"
"$bin" restore
expect 1 2
sed -i 's/^cpus = .*/cpus = "auto"/' /run/test.toml
for c in 4 5; do echo 397 >"/run/cpu/cpu$c/cpu_capacity"; done
launch
expect d0 d0
echo 4 >"$q2"
touch /run/hot
logged 'RPS ownership changed'
expect d0 4
kill "$pid"
wait "$pid" || :
unset pid
"$bin" restore
expect 1 4
kill "$writer"
trap - EXIT
echo 'PASS adaptive RPS load, capacity classes, cooldown, interrupted remap and queue ownership'
