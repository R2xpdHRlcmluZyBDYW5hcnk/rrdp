#!/bin/bash
# Exercise the service entry point, its readiness socket, and actual pinned
# ingress/egress links. Never attach a test program in the host namespace.
set -euo pipefail
source tests/route-lab.sh
sed -i -e 's/^forwarding = .*/forwarding = "kernel"/' \
    -e '/^\[routing\]$/a rules = []' \
    -e 's/^interval_ms = .*/interval_ms = 1500/' /run/test.toml
sed 's/eth0/eth2/g' examples/one-way.toml >> /run/test.toml
# Protect the other interface independently while the delayed one is absent.
sed -i '/^\[routing.firewall\]/,$ { /^rules = \[$/a\    {interface="eth1",host_input=true,early=true,protocol="icmp",action="allow"},
}' /run/test.toml
ip link set eth2 down
ip link set eth2 name delayed
trap 'tail -20 /run/log' EXIT
python3 - "$bin" <<'PY'
import os, socket, subprocess, sys, time
from pathlib import Path

def cmd(*args):
    subprocess.run(args, check=True)

def wait_for(predicate):
    for _ in range(200):
        if predicate():
            return
        time.sleep(.05)
    raise AssertionError("timeout")

def ping():
    return subprocess.run(["ip", "netns", "exec", "ns2", "ping", "-c1", "-W0.3",
                           "10.2.0.1"], stdout=subprocess.DEVNULL).returncode

pins = [Path("/sys/fs/bpf/rrdp-65746832-" + suffix) for suffix in ("in", "out")]
other = [Path("/sys/fs/bpf/rrdp-65746831-" + suffix) for suffix in ("in", "out")]
with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify, open("/run/log", "wb") as log:
    os.environ["NOTIFY_SOCKET"] = "/run/notify"
    notify.bind(os.environ["NOTIFY_SOCKET"])
    notify.settimeout(8)
    def launch():
        return subprocess.Popen([sys.argv[1], "serve", "/run/test.toml"],
                                stdout=log, stderr=log)
    def ready():
        assert notify.recv(1024).startswith(b"READY=1\n")
        assert all(p.exists() for p in pins)
    def stop(proc):
        proc.kill()
        proc.wait(timeout=3)
    proc = launch()
    try:
        assert notify.recv(1024).startswith(b"EXTEND_TIMEOUT_USEC=")
        assert not any(p.exists() for p in pins)
        assert all(p.exists() for p in other)
        cmd("ip", "netns", "exec", "ns1", "ping", "-c1", "-W1", "10.1.0.1")
        cmd("ip", "link", "set", "delayed", "name", "eth2")
        ready()
        cmd("ip", "link", "set", "eth2", "up")
        assert ping() == 1
        assert "READY effective" not in Path("/run/log").read_text()
        stop(proc)
        assert ping() == 1
        proc = launch()
        ready()
        wait_for(lambda: "READY effective" in Path("/run/log").read_text())
        old = [p.stat().st_ino for p in pins]
        cmd("ip", "link", "del", "eth2")
        time.sleep(1.8)
        assert proc.poll() is None
        cmd("ip", "link", "add", "eth2", "type", "veth", "peer", "p2", "netns", "ns2")
        wait_for(lambda: all(p.stat().st_ino != i for p, i in zip(pins, old)))
        cmd("ip", "addr", "add", "10.2.0.1/24", "dev", "eth2")
        cmd("ip", "link", "set", "eth2", "up")
        cmd("ip", "-n", "ns2", "link", "set", "p2", "up")
        cmd("ip", "-n", "ns2", "addr", "add", "10.2.0.2/24", "dev", "p2")
        assert proc.poll() is None
        stop(proc)
        assert ping() == 1
        cmd(sys.argv[1], "unguard", "eth2")
        assert all(p.exists() for p in other)
        cmd(sys.argv[1], "unguard", "eth1")
        assert ping() == 0
        print("PASS independent guards, delayed device, restart, replacement and unguard")
    finally:
        if proc.poll() is None:
            stop(proc)
PY
