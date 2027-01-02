"""Run only inside the private namespace set up by probes.sh."""
from contextlib import contextmanager
from ipaddress import IPv6Address
import os
from pathlib import Path
import resource
import socket
import struct
import subprocess
import sys
import time

assert os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net")
assert os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt")
ROUTER = [sys.argv[1], "run", "/run/test.toml"]
RELAY = [os.environ["RELAY6"], "-f", "-c", "/run/relay.json"]
NAME = "rrdp.control"
os.environ["RELAY_IO_SOCKET"] = NAME


@contextmanager
def running(cmd, name):
    path = Path("/run", name)
    with path.open("w") as log:
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
        try:
            yield path, proc.pid
            assert proc.poll() is None
        except Exception:
            print(path.read_text()[-1200:], file=sys.stderr)
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=4)


def wait(check):
    until = time.monotonic() + 4
    while not check():
        assert time.monotonic() < until, "timed out"
        time.sleep(.01)


def ip(*args):
    return subprocess.check_output(["ip", "-6", *args], text=True)


def temporary(dst):
    return "metric 128 " in ip("route", "show", "exact", dst + "/128", "dev", "eth1")


def channel():
    peer = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    peer.settimeout(3)
    return peer


def record(dst):
    return IPv6Address(dst).packed + IPv6Address("fe80::1:1").packed + bytes([0, 58]) + bytes(14) + bytes([128]) + bytes(7)


# A failed kernel send must be acknowledged as a failure. Then check a real
# worker triggered by each of several distinct upstream neighbor requests.
with running(ROUTER, "router.log") as (main_log, router_pid):
    # bind() makes the name visible before listen() sets SO_ACCEPTCON.
    wait(lambda: any(row.split()[3] == "00010000" and row.endswith("@" + NAME)
                     for row in Path("/proc/net/unix").read_text().splitlines()))
    with channel() as peer:
        peer.connect("\0" + NAME)
        peer.sendall(b"\x02\x06eth1")
        assert peer.recv(16) == struct.pack("!BI", 2, 700)
        peer.sendall(record("2001:db8:2::70"))
        assert peer.recv(16) == struct.pack("!i", 101)
        peer.sendall(record("2001:db8:1::2"))
        assert peer.recv(16) == bytes(4)
    with running(RELAY, "real.log") as (relay_log, _):
        time.sleep(.8)
        for i in range(41, 47):
            dst = f"2001:db8:2::{i}"
            subprocess.run(["ip", "netns", "exec", "ns2", "ping", "-6", "-q", "-c1",
                            "-W", ".15", dst], stdout=subprocess.DEVNULL, timeout=3)
            wait(lambda: dst in ip("neigh", "show", "dev", "eth1", "to", dst))
            wait(lambda: not temporary(dst))
        assert not relay_log.read_bytes()
        # Startup reports the enforced address-space limit even at error level.
        # Require the exact value and no additional output.
        soft, hard = resource.prlimit(router_pid, resource.RLIMIT_AS)
        assert 0 < soft == hard
        assert main_log.read_bytes() == f"rrdp memory limit={soft} bytes (at most 50% of MemTotal)\n".encode()
        print("kernel status, real neighbor discovery and error-only logging PASS")


# A stub transport controls the order of completion and disconnect. The real
# relay owns the actual netlink route in this isolated network namespace.
def register():
    conn, _ = server.accept()
    conn.settimeout(3)
    req = conn.recv(64)
    version, role, name = req[0], req[1], req[2:].decode()
    assert version == (2 if role == 6 else 1)
    conn.sendall(struct.pack("!BI", 2, 700) if role == 6 else bytes([1]))
    peers[name, role] = conn
    return name, role


with channel() as server:
    server.bind("\0" + NAME)
    server.listen()
    peers = {}
    with running(RELAY, "controlled.log") as (relay_log, _):
        for _ in range(8):
            register()
        reconnect = False
        for i, mode in enumerate(("ok", "errno", "short", "oversized", "disconnect", "timeout", "ok")):
            dst = f"2001:db8:2::{i+71}"
            packet = bytearray(64)
            packet[:8] = struct.pack("!IHBB", 6 << 28, 24, 58, 255)
            packet[8:24] = IPv6Address("fe80::2:2").packed
            packet[24:40] = IPv6Address("ff02::1:ff00:1").packed
            packet[40] = 135
            packet[48:64] = IPv6Address(dst).packed
            peers["eth2", 5].sendall(bytes(48) + packet)
            if reconnect:
                assert register() == ("eth1", 6)
            sock = peers["eth1", 6]
            assert sock.recv(100) == record(dst)
            time.sleep(.04)
            assert temporary(dst), "route removed before send confirmation"
            reconnect = mode not in ("ok", "errno")
            if mode == "disconnect":
                sock.close()
            elif mode != "timeout":
                sock.sendall({"ok": bytes(4), "errno": struct.pack("!i", 101),
                              "short": bytes(3), "oversized": bytes(5)}[mode])
            wait(lambda: not temporary(dst))
            if mode == "timeout":
                assert sock.recv(16) == b"", "a late ACK could still be consumed"
        wait(lambda: relay_log.read_text().count("IPv6 neighbor probe on eth1:") == 5)
        assert "os error 101" in relay_log.read_text()
        print("delayed ACK, errno, bad records, disconnect, timeout and recovery PASS")
