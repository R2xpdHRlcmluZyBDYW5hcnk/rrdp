"""Run only inside dpdk-lab.sh. Validate both directions through the TUNs."""
import fcntl
import os
import select
import struct
import subprocess
import sys
import time

tuns = {}
for name in ("proxy0", "gaming0"):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH", name.encode(), 0x1001))
    tuns[fd] = name

client = """
import socket,sys
v6 = ":" in sys.argv[1]
s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
if v6:
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_TCLASS, int(sys.argv[3]) << 2)
else:
    s.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, int(sys.argv[3]) << 2)
s.connect((sys.argv[1], int(sys.argv[2])))
s.send(sys.argv[4].encode())
assert s.recv(512) == sys.argv[4].encode()
"""
cases = [
    ("10.2.0.2", 53 if os.getenv("POLICY") else 9234, 0, "proxy0"),
    ("203.0.113.1", 9233, 4, "gaming0"),
]
if sys.argv[1:] == ["mac"]:
    cases = [(dst, 9432, 0, "gaming0") for dst in ("10.2.0.2", "2001:db8:2::2")]
for dst, port, dscp, name in cases:
    token = os.urandom(16).hex()
    proc = subprocess.Popen(["ip", "netns", "exec", "ns1", "python3", "-c",
                             client, dst, str(port), str(dscp), token])
    until = time.monotonic() + 2
    while time.monotonic() < until:
        for fd in select.select(list(tuns), [], [], 0.2)[0]:
            b = os.read(fd, 65536)
            if not b.endswith(token.encode()):
                continue
            assert tuns[fd] == name
            # Swap addresses and UDP ports, preserving checksum sums.
            if ":" in dst:
                assert b[0] >> 4 == 6 and b[7] == 63 and b[6] == 17
                echo = b[:8]+b[24:40]+b[8:24]+b[42:44]+b[40:42]+b[44:]
            else:
                assert b[0] >> 4 == 4 and b[8] == 63 and b[9] == 17
                echo = b[:12]+b[16:20]+b[12:16]+b[22:24]+b[20:22]+b[24:]
            assert os.write(fd, echo) == len(b)
            break
        else:
            continue
        break
    else:
        proc.kill()
        proc.wait()
        raise AssertionError("no marked packet on " + name)
    assert proc.wait(timeout=4) == 0
    print("TUN request/reply PASS", name, dst)
for dst in ("10.1.0.2", "2001:db8:1::2"):
    cmd = ["ip", "netns", "exec", "ns2", "ping", "-c1", "-W1", dst]
    assert subprocess.run(cmd, stdout=subprocess.DEVNULL).returncode == 1
print("unsolicited WAN IPv4/IPv6 denied PASS")
