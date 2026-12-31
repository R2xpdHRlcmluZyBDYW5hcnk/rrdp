#!/bin/bash
# Exercise single-vector NICs with synthetic IRQs. Never write host affinity.
set -euo pipefail
bin=$(realpath -e "$1")
if [[ -z "${RRDP_IRQ_LAB:-}" ]]; then
    export RRDP_IRQ_LAB=1
    exec unshare -mn --propagation private bash "$0" "$bin"
fi
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
mount -t tmpfs tmpfs /run
mkdir -m700 /run/rrdp
mount -t tmpfs tmpfs /sys
mount -t tmpfs tmpfs /proc/irq
mkdir -p /sys/devices/system/cpu
echo 0-7 >/sys/devices/system/cpu/online
for cpu in {4..7}; do
    mkdir "/sys/devices/system/cpu/cpu$cpu"
    echo 1024 >"/sys/devices/system/cpu/cpu$cpu/cpu_capacity"
done
for id in 1 2; do
    d=/sys/class/net/eth$id
    mkdir -p "$d/device" "$d/statistics" "$d/queues/rx-0" "/sys/kernel/irq/$id" "/proc/irq/$id"
    echo eth$id >"/sys/kernel/irq/$id/actions"
    echo "$id" >"$d/ifindex"
    echo up >"$d/operstate"
    echo 0 >"$d/queues/rx-0/rps_cpus"
    echo 0 >"$d/queues/rx-0/rps_flow_cnt"
    echo 4 >"/proc/irq/$id/smp_affinity_list"
    ln -s smp_affinity_list "/proc/irq/$id/effective_affinity_list"
done
for file in interrupts stat; do
    touch "/run/$file"
    mount --bind "/run/$file" "/proc/$file"
done
sed -e 's/^interfaces = .*/interfaces = ["eth1","eth2"]/' -e 's/^log_level = .*/log_level = "info"/' \
    -e 's/^interval_ms = .*/interval_ms = 100/' -e 's/^cooldown_ms = .*/cooldown_ms = 1200/' \
    -e '/^\[routing\]/,$s/^enabled = true/enabled = false/' rrdp.toml >/run/test.toml
python3 - <<'PY' &
import os, time
fds = {}
def write(path, value):
    if path not in fds:
        fds[path] = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
    os.pwrite(fds[path], value.encode(), 0)
busy, idle, n = [0]*8, [0]*8, 0
counts = {1: [0]*8, 2: [0]*8}
while True:
    shifted = os.path.exists('/run/shift')
    increment = int(not os.path.exists('/run/idle'))
    n += increment
    irq = ' '.join(f'CPU{c}' for c in range(8)) + '\n'
    for i in [1, 2]:
        write(f'/sys/class/net/eth{i}/statistics/rx_packets', f'{n:016d}\n')
        with open(f'/proc/irq/{i}/effective_affinity_list') as fp:
            cpu = fp.read().strip()
        if cpu:
            counts[i][int(cpu)] += increment
        irq += f'{i}: ' + ' '.join(f'{x:016d}' for x in counts[i]) + f' eth{i}\n'
    write('/run/interrupts', irq)
    rows = []
    for i, load in enumerate([10]*4 + ([10, 90, 5, 30] if shifted else [90, 5, 20, 30])):
        busy[i] += load
        idle[i] += 100-load
        rows.append(f'cpu{i} {busy[i]:016d} 0 0 {idle[i]:016d} 0 0 0 0\n')
    write('/run/stat', ''.join(rows))
    time.sleep(.02)
PY
writer=$!
trap 'kill "$writer" "${pid:-}" 2>/dev/null || :; tail -20 /run/log || :' EXIT
function expect {
    for i in {1..150}; do
        if grep -qE "$2" "$1" 2>/dev/null; then return; fi
        sleep .03
    done
    echo "expected $2 in $1" >&2
    exit 1
}
expect /proc/stat '^cpu7 '
taskset -c 4-7 "$bin" run /run/test.toml >/run/log 2>&1 &
pid=$!
expect /run/log 'MOVE eth2 IRQ 2 CPU4 -> CPU5'
touch /run/shift
sleep .6
test "$(cat /proc/irq/2/effective_affinity_list)" = 5
expect /run/log 'MOVE eth2 IRQ 2 CPU5 -> CPU6'
sleep .6
test "$(cat /proc/irq/1/effective_affinity_list)" = 4
test "$(grep -c '^MOVE ' /run/log)" = 2
for d in eth1 eth2; do
    test "$(cat /sys/class/net/"$d"/queues/rx-0/rps_cpus)" = 000000f0
done
touch /run/idle
expect /run/log 'RPS remapped 000000f0 -> 000000d0'
kill -KILL "$pid"
wait "$pid" || :
unset pid
"$bin" restore
for id in 1 2; do
    test "$(cat /proc/irq/"$id"/effective_affinity_list)" = 4
    test "$(cat /sys/class/net/eth"$id"/queues/rx-0/rps_cpus)" = 0
done
echo 'PASS single-vector IRQ load shifts, cooldown, RPS traffic guard and restore'
