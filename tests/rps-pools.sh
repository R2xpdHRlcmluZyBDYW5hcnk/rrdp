#!/bin/bash
# Exercise the installed defaults on actual veth RX queues in a private lab.
set -euo pipefail
bin=$(realpath -e "$1")
if [[ -z "${RRDP_POOL_LAB:-}" ]]; then
    export RRDP_POOL_LAB=1
    exec unshare -mn --propagation private bash "$0" "$bin"
fi
[[ $(readlink /proc/self/ns/net) != "$(readlink /proc/1/ns/net)" ]]
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /run
mkdir -m700 /run/rrdp
ip link add rf-a numrxqueues 7 numtxqueues 7 type veth peer rf-b
ip link set rf-a up
ip link set rf-b up
sed -e 's/^log_level = .*/log_level = "info"/' -e 's/^interval_ms = .*/interval_ms = 100/' \
    -e 's/^interfaces = .*/interfaces = ["rf-a"]/' \
    -e '/^\[routing\]/,$s/^enabled = true/enabled = false/' rrdp.toml >/run/test.toml
touch /run/stat
mount --bind /run/stat /proc/stat
mkdir /run/cpu
cp /sys/devices/system/cpu/online /run/cpu/
mount --bind /run/cpu /sys/devices/system/cpu
python3 - "$bin" <<'PY'
from pathlib import Path
import os, subprocess, sys, time
queues = sorted(Path('/sys/class/net/rf-a/queues').glob('rx-*/rps_cpus'))
assert len(queues) == 7
def masks():
    return [int(p.read_text().strip().replace(',', ''), 16) for p in queues]
original = masks()
available = sorted(os.sched_getaffinity(0))
def exercise(pool):
    hot = min(pool)
    full = sum(1 << c for c in pool)
    reduced = full ^ (1 << hot) if len(pool) > 1 else full
    with open('/run/stat', 'wb') as f, open('/run/log', 'w') as log:
        def tick(n):
            def row(c):
                b = 99 if c == hot else 1
                return f'cpu{c} {b*n:016d} 0 0 {(100-b)*n:016d} 0 0 0 0\n'
            os.pwrite(f.fileno(), ''.join(map(row,pool)).encode(), 0)
        tick(1)
        proc = subprocess.Popen([sys.argv[1], 'run', '/run/test.toml'], stderr=log,
                                preexec_fn=lambda: os.sched_setaffinity(0, pool))
        try:
            for n in range(2, 252):
                time.sleep(.02)
                tick(n)
                text = Path('/run/log').read_text()
                assert proc.poll() is None, text
                if n > 24 and 'READY' in text and masks() == [reduced]*len(queues):
                    break
            else:
                raise AssertionError((pool, masks(), reduced, text))
            words = ','.join(f'{(full >> i) & 0xffffffff:08x}'
                             for i in range((max(pool)//32)*32, -1, -32))
            assert text.count(f'mask={words}\n') == len(queues), text
            print(f'PASS CPUs={len(pool)} queues={len(queues)} mask={full:x} -> {reduced:x}')
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=5)
            subprocess.run([sys.argv[1], 'restore'], check=True)
            assert masks() == original
for size in sorted({1,2,3,4,5,6,8,12,16,24,32,len(available)}):
    if size <= len(available):
        exercise(available[:size])
if len(available) >= 3:
    exercise(available[::2])
PY
